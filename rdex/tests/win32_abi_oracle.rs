//! A host oracle for the 32-bit ABI: the argument counts, and the placement.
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
//! Until it landed, the tree said the Win64 ABI was hardware-verified
//! (`win64_abi_oracle.rs`) and the 32-bit ABI was hand-verified — and those are
//! not the same claim. `win32_abi_test.rs` checks the 32-bit paths thoroughly,
//! but every expectation in it was written by the same person who wrote the
//! implementation, which is the arrangement the ADC carry-out bug survived in
//! `remu64` and the four `setup_fastcall` bugs survived one level up.
//!
//! Two halves, each with a different authority, because the two claims have
//! different kinds of answer:
//!
//! ## 1. The argument counts — Microsoft's own decoration
//!
//! Stage 6.6 makes every emulated import carry a [`ShimAbi`], and the
//! `__stdcall` ones carry an argument count that the trampoline pops by. A
//! count that is merely plausible is the silent-wrong-answer shape: the return
//! value is unaffected and the guest's ESP is wrong from that call onwards.
//!
//! A 32-bit `__stdcall` symbol is decorated `_Name@N`, where **`N` is the
//! argument-area size in bytes**, and the Windows SDK's x86 import libraries
//! carry the decoration Microsoft's own compiler produced. So this file reads
//! them: every `ShimAbi::Stdcall { argc }` must appear as `_Name@{4*argc}`, and
//! every `ShimAbi::Cdecl` must appear **undecorated and with no decorated form
//! anywhere** — which is what `__cdecl` looks like, and is a two-sided check
//! rather than an absence that could just mean "not present". A
//! `ShimAbi::X64Only` row must appear in **neither** form — it claims no
//! 32-bit callee exists, and an x86 library that carries the name in either
//! shape is that callee — **and** must be an export of this host's 64-bit
//! `ntdll.dll`, because absence alone is also what a misspelling looks like.
//! The count of such rows is pinned, not floored, because each is a separate
//! claim.
//!
//! The list checked is not transcribed here. It is
//! [`WindowsEnvironment::registered_abis`], asked of a live environment, so
//! what the host checks is what the crate registered. A hand-copied list is the
//! one way this kind of check goes quietly wrong.
//!
//! ## 2. The placement — a compiler-emitted 32-bit callee, run twice
//!
//! Stage 6.5's [`setup_win32_call`] decides where each argument goes. The
//! reference is `rustc` targeting `i686-pc-windows-msvc`: a fixture crate is
//! cross-compiled once, its callee bytes are lifted out of the resulting PE
//! **by Stage 5's own loader**, and the same bytes are run twice —
//!
//! - under `remu64` in `Mode32`, with the arguments marshalled by the real
//!   [`FunctionExecutor::execute_win32_function`] path, and
//! - on **this CPU**, through a compatibility-mode excursion — a far jump to a
//!   `D/B=1, L=0` code segment, which is how `remu64`'s own Mode32 oracle gets
//!   at 32-bit semantics — where a compiler-emitted *caller* in the same
//!   fixture places the arguments.
//!
//! Nothing here names a slot, an offset or a register. The expectation is
//! whatever the native run produced; if `setup_win32_call` puts a value
//! anywhere other than where MSVC's own call sequence puts it, the identical
//! bytes of callee read a different value and the two runs disagree.
//!
//! No child process and no IPC: the excursion is a function call, and the
//! loader is the one this crate already ships.
//!
//! # Host requirements
//!
//! Windows on x86-64 throughout. Part 1 additionally needs the Windows SDK's
//! x86 import libraries; part 2 needs the `i686-pc-windows-msvc` target for the
//! pinned toolchain and a 32-bit user code segment at selector `0x23`.
//! `RDEX_REQUIRE_WIN32_ABI_ORACLE=1` turns every one of those skips into a
//! failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` with exactly one `#[allow]`ed block
//! and nothing here changes that. `tests/` is a separate crate and deliberately
//! exempt: leaving long mode to run compiler-emitted 32-bit code on the host
//! CPU is the point of this file, as JITting an instruction is the point of
//! `remu64/tests/differential/`.

mod host_files;

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many cases have skipped. Nothing reads it at runtime; it exists so a
/// skip is *countable* rather than only an `eprintln!` that `cargo test`
/// swallows for a passing test.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether a skip must be a failure.
fn strict() -> bool {
    std::env::var("RDEX_REQUIRE_WIN32_ABI_ORACLE").as_deref() == Ok("1")
}

/// The decision behind every gate below, taking both inputs as arguments so the
/// strict-mode panic can be exercised on a host that has the capability — there
/// is otherwise no way to prove that path works without a machine that lacks
/// it.
///
/// `what` is what could not be measured, and it reaches the panic message: a
/// gate that said only "skipped" would leave whoever set the variable guessing
/// which of three capabilities their host is missing.
fn oracle_check(capable: bool, strict: bool, what: &str) -> bool {
    if capable {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_WIN32_ABI_ORACLE=1 but this host cannot {what}: the comparisons that \
             depend on it did not run, so they verified nothing"
        );
    }
    eprintln!("skipping: this host cannot {what}");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true, "do the thing"));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false, "do the thing"));
}

#[test]
fn a_capable_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true, "do the thing"));
}

/// On a host the comparisons were compiled away on, the only thing left to
/// check is that the gate says so rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_win32_abi_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !oracle_check(
            cfg!(all(windows, target_arch = "x86_64")),
            strict(),
            "run 32-bit Windows code"
        ),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

// ===========================================================================
// Part 1 — the argument counts, against the SDK's x86 import libraries.
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
mod counts {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so
    /// a host the gate says can run the oracle whose comparisons are
    /// nonetheless not compiled is a named build error rather than a binary
    /// that reports `ok` having compared nothing.
    ///
    /// Measured, not feared: adding one false term to this module's
    /// `#[cfg]` took this file from its full comparison count down to the
    /// three `oracle_check` unit tests, and it still reported `ok` with all
    /// twenty-seven strict-mode variables set.
    pub(super) const COMPILED: () = ();
    use super::{oracle_check, strict};
    use rdex::winapi::ShimAbi;
    use rdex::{ProcessArchitecture, WindowsEnvironment};
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::path::PathBuf;

    /// Where the Windows SDK keeps its 32-bit import libraries.
    ///
    /// Every installed version is scanned, not only the newest: a name that has
    /// been dropped from the current SDK — `wcsstr` is one — is still a name
    /// this crate shims, and an older library is a perfectly good record of the
    /// decoration Microsoft compiled for it.
    fn sdk_x86_library_directories() -> Vec<PathBuf> {
        let roots = [
            r"C:\Program Files (x86)\Windows Kits\10\Lib",
            r"C:\Program Files\Windows Kits\10\Lib",
        ];
        let mut directories = Vec::new();
        for root in roots {
            let Ok(entries) = std::fs::read_dir(root) else {
                continue;
            };
            for entry in entries.flatten() {
                for leaf in ["um", "ucrt"] {
                    let candidate = entry.path().join(leaf).join("x86");
                    if candidate.is_dir() {
                        directories.push(candidate);
                    }
                }
            }
        }
        directories
    }

    /// What the import libraries say, as two indexes:
    ///
    /// - decorated: `Name` to every `@N` it was seen with. More than one `N`
    ///   for a name would mean two libraries disagree, which is reported rather
    ///   than resolved.
    /// - undecorated: every `_Name` seen with no `@N`, which is what a
    ///   `__cdecl` symbol looks like.
    struct Decorations {
        decorated: HashMap<String, BTreeSet<u32>>,
        undecorated: HashSet<String>,
        libraries: usize,
        /// The libraries that could not be read (task HOSTREAD).
        unread: crate::host_files::HostFiles,
    }

    /// The index, read once per test binary.
    ///
    /// Every case below asks the same ~300 MB of import library the same
    /// question, and `cargo test` runs them in one process, so the read is
    /// shared. Without this the scan happens once per test and the gate pays
    /// for it each time.
    static DECORATIONS: std::sync::OnceLock<Decorations> = std::sync::OnceLock::new();

    fn decorations(directories: &[PathBuf]) -> &'static Decorations {
        DECORATIONS.get_or_init(|| read_decorations(directories))
    }

    /// Read every archive in `directories` and index the symbol names in it.
    ///
    /// A `.lib` import archive is not parsed as an archive here, deliberately:
    /// the symbol names are ASCII runs in the file and the question asked of
    /// them — "does `_Sleep@4` occur, and does `_Sleep@8` not" — is answered by
    /// the same tokens either way. Parsing the COFF archive format to reach the
    /// identical bytes would be a second thing to get wrong.
    fn read_decorations(directories: &[PathBuf]) -> Decorations {
        let mut decorated: HashMap<String, BTreeSet<u32>> = HashMap::new();
        let mut undecorated: HashSet<String> = HashSet::new();
        let mut libraries = 0;
        let mut unread = crate::host_files::HostFiles::new();

        for directory in directories {
            let Ok(entries) = std::fs::read_dir(directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("lib"))
                {
                    continue;
                }
                let Some(bytes) = unread.read(&path) else {
                    continue;
                };
                libraries += 1;
                for token in symbol_tokens(&bytes) {
                    index_token(token, &mut decorated, &mut undecorated);
                }
            }
        }

        Decorations {
            decorated,
            undecorated,
            libraries,
            unread,
        }
    }

    /// Split a library's bytes into maximal runs of symbol characters.
    fn symbol_tokens(bytes: &[u8]) -> impl Iterator<Item = &str> {
        fn is_symbol_byte(byte: u8) -> bool {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'@' | b'$' | b'?' | b'.')
        }
        bytes
            .split(|&byte| !is_symbol_byte(byte))
            .filter(|run| !run.is_empty())
            .filter_map(|run| std::str::from_utf8(run).ok())
    }

    /// Record one token, if it is a C symbol in one of the two shapes that
    /// matter. `__imp_` prefixes are stripped: an import library holds both the
    /// thunk symbol and the `__imp_` pointer to it, and they carry the same
    /// decoration.
    fn index_token(
        token: &str,
        decorated: &mut HashMap<String, BTreeSet<u32>>,
        undecorated: &mut HashSet<String>,
    ) {
        let token = token.strip_prefix("__imp_").unwrap_or(token);
        let Some(body) = token.strip_prefix('_') else {
            return;
        };
        match body.split_once('@') {
            Some((name, bytes)) => {
                if !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && let Ok(bytes) = bytes.parse::<u32>()
                {
                    decorated.entry(name.to_string()).or_default().insert(bytes);
                }
            }
            None => {
                if body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    undecorated.insert(body.to_string());
                }
            }
        }
    }

    /// The presence half of the `X64Only` check: `GetProcAddress` on this
    /// process's own 64-bit `ntdll.dll`, which is where every such export
    /// lives (`kernel32`'s copy of `RtlLookupFunctionEntry` is a forwarder to
    /// it). Declared here rather than pulled in as a dependency, as the
    /// placement half does with its own three calls.
    fn host_ntdll_exports(name: &str) -> bool {
        #[allow(non_snake_case)]
        mod ntdll {
            unsafe extern "system" {
                pub fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
                pub fn GetProcAddress(
                    module: *mut core::ffi::c_void,
                    name: *const u8,
                ) -> *const core::ffi::c_void;
            }
        }
        let wide: Vec<u16> = "ntdll.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let narrow = std::ffi::CString::new(name).expect("an export name has no NUL");
        // SAFETY: both strings are NUL-terminated by construction; ntdll is
        // mapped in every Windows process and the handle is checked.
        unsafe {
            let module = ntdll::GetModuleHandleW(wide.as_ptr());
            assert!(!module.is_null(), "every Windows process has ntdll mapped");
            !ntdll::GetProcAddress(module, narrow.as_ptr() as *const u8).is_null()
        }
    }

    /// Every implemented shim and the ABI it was registered with, asked of a
    /// real environment rather than transcribed.
    fn registered() -> Vec<(String, ShimAbi)> {
        let mut environment = WindowsEnvironment::for_layout(
            0x7020_0000,
            &rdex::AddressSpaceLayout::for_architecture(ProcessArchitecture::X86).unwrap(),
        );
        let mut engine = scratch_engine();
        environment.install(&mut engine).unwrap();
        environment
            .registered_abis()
            .into_iter()
            .map(|(name, abi)| (name.to_string(), abi))
            .collect()
    }

    /// An engine with nothing in it, so `install` has somewhere to map the
    /// trampoline page and the heap.
    fn scratch_engine() -> rdex::GuestEngine {
        use remu64::EngineMode;
        use remu64::memory::{CowMemory, OwnedMemory};
        let backing: rdex::process_trait::VmMemory = std::sync::Arc::new(OwnedMemory::new());
        remu64::Engine::new_memory(EngineMode::Mode32, CowMemory::new(backing))
    }

    /// The whole of part 1.
    ///
    /// One test rather than one per name: the libraries are ~100 MB and reading
    /// them once is the expensive part, so 165 comparisons share the read. The
    /// per-name detail is in the failure message, which names every
    /// disagreement rather than only the first.
    #[test]
    fn every_registered_argument_count_matches_the_hosts_own_decoration() {
        let directories = sdk_x86_library_directories();
        if !oracle_check(
            !directories.is_empty(),
            strict(),
            "find the Windows SDK's x86 import libraries, which are where the __stdcall argument \
             decorations Microsoft compiled actually live",
        ) {
            return;
        }

        let decorations = decorations(&directories);
        assert!(
            decorations.libraries >= 100,
            "only {} import libraries were readable under {:?}; the SDK directory exists but is \
             empty enough that an agreement below would mean nothing; {}",
            decorations.libraries,
            directories,
            decorations.unread.report()
        );

        let shims = registered();
        assert!(
            shims.len() >= 159,
            "the environment registers 174 shims but only {} came back with an ABI — a check \
             over an empty list agrees with everything",
            shims.len()
        );

        let mut confirmed_stdcall = 0usize;
        let mut confirmed_cdecl = 0usize;
        let mut confirmed_x64_only = 0usize;
        let mut unresolved: Vec<String> = Vec::new();
        let mut wrong: Vec<String> = Vec::new();

        for (name, abi) in &shims {
            match abi {
                ShimAbi::Stdcall { argc } => {
                    let expected = 4 * u32::from(*argc);
                    match decorations.decorated.get(name.as_str()) {
                        // The bucket that means "could not measure" for a
                        // count. It is capped at zero below: every __stdcall
                        // shim this crate registers is a real Windows export
                        // and its import library is on this host.
                        None => unresolved.push(format!(
                            "{name}: no `_{name}@N` in any x86 import library, so its argc={argc} \
                             was checked against nothing"
                        )),
                        Some(seen) if seen.contains(&expected) => {
                            confirmed_stdcall += 1;
                            if seen.len() > 1 {
                                wrong.push(format!(
                                    "{name}: the import libraries carry more than one decoration \
                                     {seen:?}, so which one this shim means is ambiguous"
                                ));
                            }
                        }
                        Some(seen) => wrong.push(format!(
                            "{name}: registered as __stdcall({argc}), i.e. `_{name}@{expected}`, \
                             but the host's import library says {seen:?} — the trampoline would \
                             pop {expected} bytes where the real callee pops {}",
                            seen.iter()
                                .map(u32::to_string)
                                .collect::<Vec<_>>()
                                .join(" or ")
                        )),
                    }
                }
                ShimAbi::Cdecl => {
                    if let Some(seen) = decorations.decorated.get(name.as_str()) {
                        wrong.push(format!(
                            "{name}: registered as __cdecl, so the trampoline pops nothing — but \
                             the host's import library decorates it {seen:?}, which is a \
                             callee-pop convention"
                        ));
                    } else if decorations.undecorated.contains(name.as_str()) {
                        // Two-sided: undecorated *and* actually present. An
                        // absence alone would agree with a name that is simply
                        // not a Windows symbol at all.
                        confirmed_cdecl += 1;
                    } else {
                        unresolved.push(format!(
                            "{name}: neither `_{name}` nor `_{name}@N` occurs in any x86 import \
                             library, so its __cdecl classification was checked against nothing"
                        ));
                    }
                }
                ShimAbi::X64Only => {
                    // Two-sided, like the `__cdecl` arm. The *absence* half: a
                    // 64-bit-only export has no `_Name@N` and no `_Name` in
                    // any x86 import library, because no 32-bit DLL exports
                    // it; one that does is a registration hiding a real count
                    // behind "no callee". The *presence* half: the name is a
                    // real export of this host's 64-bit `ntdll.dll` — absence
                    // alone would also confirm a misspelling, which is in no
                    // library of any width.
                    if let Some(seen) = decorations.decorated.get(name.as_str()) {
                        wrong.push(format!(
                            "{name}: registered as a 64-bit-only export, but the host's x86 import libraries decorate it {seen:?} — it has a 32-bit callee and a count, and the registration must carry that count"
                        ));
                    } else if decorations.undecorated.contains(name.as_str()) {
                        wrong.push(format!(
                            "{name}: registered as a 64-bit-only export, but the host's x86 import libraries carry `_{name}` undecorated — it has a 32-bit __cdecl callee"
                        ));
                    } else if !host_ntdll_exports(name) {
                        wrong.push(format!(
                            "{name}: registered as a 64-bit-only export, and it is absent from the x86 import libraries — but this host's 64-bit ntdll.dll does not export it either, so the name is not a Windows export of any width"
                        ));
                    } else {
                        confirmed_x64_only += 1;
                    }
                }
            }
        }

        assert!(
            wrong.is_empty(),
            "the host's import libraries disagree with {} registration(s):\n  {}",
            wrong.len(),
            wrong.join("\n  ")
        );

        // Ratchet one: the zero-cap on the bucket that means "not measured",
        // for the half that carries a number.
        let unresolved_counts = shims
            .iter()
            .filter(|(name, abi)| {
                matches!(abi, ShimAbi::Stdcall { .. })
                    && !decorations.decorated.contains_key(name.as_str())
            })
            .count();
        assert_eq!(
            unresolved_counts,
            0,
            "every __stdcall shim's count must be checked against a real decoration, but {} \
             could not be:\n  {}",
            unresolved_counts,
            unresolved.join("\n  ")
        );

        // Ratchet two: a floor on what was actually measured. Without it a
        // scan that silently indexed nothing would leave `wrong` empty and the
        // whole test green.
        assert!(
            confirmed_stdcall >= 128,
            "only {confirmed_stdcall} __stdcall counts were confirmed against the host; the crate registers 145 (measured 2026-09-18; RtlCaptureContext among them since wave 5 task 2, the five exception-dispatch rows since task 3, RtlUnwind since task 6)"
        );
        assert!(
            confirmed_cdecl >= 33,
            "only {confirmed_cdecl} __cdecl classifications were confirmed against the host; the crate registers 36 (RtlRestoreContext among them since wave 5 task 2)"
        );
        // Pinned rather than floored: a 64-bit-only row is a claim that no
        // 32-bit callee exists, and a second one is a second such claim that
        // needs its own measurement written beside it. One since hardening
        // wave 4 task 3 — `RtlLookupFunctionEntry`; **three** since wave 5
        // task 2 (2026-09-18), which added `RtlVirtualUnwind` and
        // `RtlUnwindEx` — and measured that the other two names it shipped,
        // `RtlCaptureContext` and `RtlRestoreContext`, are *not* 64-bit
        // only: the x86 `ntdll.lib` carries `_RtlCaptureContext@4` and an
        // undecorated `_RtlRestoreContext`, so those rows are `stdcall(1)`
        // and `Cdecl` and are counted with their kinds above. **Four** since
        // wave 5 task 3 the same day: `__C_specific_handler`, the x64
        // language handler, which no x86 import library carries (x86 SEH
        // is `_except_handler3`/`_except_handler4`, a different contract);
        // the other five names task 3 registered are in the x86 libraries
        // with the counts their rows carry and are confirmed above.
        assert_eq!(
            confirmed_x64_only, 4,
            "{confirmed_x64_only} 64-bit-only registrations were confirmed absent from the x86 import libraries; the crate registers exactly four (RtlLookupFunctionEntry, RtlVirtualUnwind, RtlUnwindEx, __C_specific_handler)"
        );

        eprintln!(
            "win32 argument counts: {confirmed_stdcall} __stdcall and {confirmed_cdecl} __cdecl registrations confirmed against {} import libraries ({}), {confirmed_x64_only} 64-bit-only registrations confirmed absent from them; {} unresolved",
            decorations.libraries,
            decorations.unread.summary(),
            unresolved.len()
        );
    }

    /// The mutation, and the reason the test above is a check rather than a
    /// coincidence: a count one slot too large must be *rejected* by the same
    /// comparison that accepts the real one.
    ///
    /// Run against the host's own decoration for a name the crate really
    /// registers, so it fails the moment the lookup stops finding anything —
    /// which is the failure mode a "no disagreements" assertion cannot see.
    #[test]
    fn a_count_that_is_one_slot_wrong_disagrees_with_the_host() {
        let directories = sdk_x86_library_directories();
        if !oracle_check(
            !directories.is_empty(),
            strict(),
            "find the Windows SDK's x86 import libraries",
        ) {
            return;
        }
        let decorations = decorations(&directories);

        // `HeapAlloc(HANDLE, DWORD, SIZE_T)` — three arguments, twelve bytes.
        let seen = decorations
            .decorated
            .get("HeapAlloc")
            .expect("kernel32's import library must carry a decoration for HeapAlloc");
        assert!(
            seen.contains(&12),
            "the host says HeapAlloc is {seen:?}, not @12"
        );
        for wrong in [8u32, 16] {
            assert!(
                !seen.contains(&wrong),
                "a count of {} slots must not agree with the host's decoration for HeapAlloc",
                wrong / 4
            );
        }

        // And the two-sided half: a __cdecl name must have no decorated form,
        // while a __stdcall name must have one.
        assert!(
            !decorations.decorated.contains_key("memcpy"),
            "`memcpy` is __cdecl and must carry no @N anywhere"
        );
        assert!(
            decorations.undecorated.contains("memcpy"),
            "`memcpy` must nevertheless be present, or its absence of decoration means nothing"
        );
    }
}

// ===========================================================================
// Part 2 — the placement, against a compiler-emitted 32-bit callee run twice.
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
mod placement {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so
    /// a host the gate says can run the oracle whose comparisons are
    /// nonetheless not compiled is a named build error rather than a binary
    /// that reports `ok` having compared nothing.
    ///
    /// Measured, not feared: adding one false term to this module's
    /// `#[cfg]` took this file from its full comparison count down to the
    /// three `oracle_check` unit tests, and it still reported `ok` with all
    /// twenty-seven strict-mode variables set.
    pub(super) const COMPILED: () = ();
    use super::{oracle_check, strict};
    use iced_x86::code_asm::*;
    use rdex::win32_call::{Abi, Win32Argument};
    use rdex::{FunctionExecutor, PeImage, ReturnKind, Win32CallOutcome};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::OnceLock;

    // -----------------------------------------------------------------------
    // The host services this file needs. Declared here rather than pulled in
    // as a dependency, exactly as `minidump_host_oracle.rs` does.
    // -----------------------------------------------------------------------
    mod win32 {
        use std::ffi::c_void;

        pub const MEM_COMMIT: u32 = 0x1000;
        pub const MEM_RESERVE: u32 = 0x2000;
        pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;

        unsafe extern "system" {
            pub fn VirtualAlloc(
                address: *mut c_void,
                bytes: usize,
                kind: u32,
                protect: u32,
            ) -> *mut c_void;
            pub fn GetCurrentProcess() -> isize;
            pub fn FlushInstructionCache(
                process: isize,
                address: *const c_void,
                bytes: usize,
            ) -> i32;
        }
    }

    // -----------------------------------------------------------------------
    // Can this host make a compatibility-mode excursion at all?
    //
    // Duplicated from `remu64/tests/differential/mode32.rs`, which cannot be
    // imported: it is a module of another crate's *test* binary, and there is
    // no way to depend on one. The comments there carry the full argument; the
    // short version is that a far jump through a selector that is absent, or
    // that describes a 64-bit or a data segment, faults inside the stub — and a
    // fault there takes the whole test process down rather than failing a test.
    // So it is decided from a descriptor read, never discovered by jumping.
    // -----------------------------------------------------------------------

    /// `KGDT64_R3_CMCODE`, the segment WOW64 runs 32-bit user code in.
    const COMPAT32_CS: u16 = 0x23;

    /// `LAR selector`: the descriptor's access-rights dword, or `None` when the
    /// processor will not read it. **`LAR` reports success by setting ZF**,
    /// which is why this is read with `setz`; `setnz` would make every host
    /// look incapable and the whole of part 2 would vanish behind a skip that
    /// looks like a pass.
    fn lar(selector: u16) -> Option<u32> {
        let mut rights: u32 = 0;
        let readable: u8;
        // SAFETY: LAR reads a descriptor table entry and writes ZF and its
        // destination register. It touches no memory and no stack, and does not
        // fault on a bad selector — it clears ZF and leaves the destination
        // alone, which is why the destination is seeded and passed as `inout`.
        unsafe {
            std::arch::asm!(
                "lar {rights:e}, {selector:e}",
                "setz {readable}",
                rights = inout(reg) rights,
                selector = in(reg) selector as u32,
                readable = out(reg_byte) readable,
                options(nomem, nostack),
            );
        }
        (readable != 0).then_some(rights)
    }

    /// `S=1`, code, `L=0`, `D/B=1` — a 32-bit user code segment. Anything else
    /// is a `#GP` inside the stub rather than an excursion.
    fn is_mode32_code_segment(rights: Option<u32>) -> bool {
        let Some(rights) = rights else {
            return false;
        };
        let bit = |n: u32| rights & (1 << n) != 0;
        bit(12) && bit(11) && !bit(21) && bit(22)
    }

    fn host_supports_the_excursion() -> bool {
        is_mode32_code_segment(lar(COMPAT32_CS))
    }

    /// The polarity of [`lar`], against hardware rather than a constant: this
    /// process is executing through its own CS, so that descriptor is readable
    /// on every host this compiles for, and a selector past any plausible table
    /// limit is readable on none. Swap the `setz` for `setnz` and this fails —
    /// which is the point, because that swap otherwise presents as a permanent
    /// quiet skip.
    #[test]
    fn lar_reports_success_by_setting_zf() {
        // Named `running_cs` rather than `cs`: `iced_x86::code_asm::*` is
        // glob-imported in this module and brings a `cs` of its own, which a
        // `let cs` here would be resolved against as a constant pattern.
        let running_cs: u16;
        // SAFETY: a register-to-register read of CS.
        unsafe {
            std::arch::asm!(
                "mov {selector:x}, cs",
                selector = out(reg) running_cs,
                options(nomem, nostack, preserves_flags),
            );
        }
        assert!(
            lar(running_cs).is_some(),
            "the code segment this process runs in must be readable"
        );
        assert!(
            lar(0xfff8).is_none(),
            "selector 0xfff8 is past the descriptor table limit"
        );
        assert!(
            !is_mode32_code_segment(lar(running_cs)),
            "this process runs in 64-bit mode, so its own CS is an L=1 segment and must be \
             refused"
        );
    }

    // -----------------------------------------------------------------------
    // The fixture: one cross-compilation, mapped once at one address.
    // -----------------------------------------------------------------------

    /// Where the fixture is built and mapped. `CARGO_TARGET_TMPDIR`, never
    /// `%TEMP%`, for the reason `minidump_host_oracle.rs` gives at length.
    fn scratch_directory() -> PathBuf {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("win32-abi-oracle");
        std::fs::create_dir_all(&root).expect("CARGO_TARGET_TMPDIR must be writable");
        if let Ok(entries) = std::fs::read_dir(&root) {
            let hour = std::time::Duration::from_secs(3600);
            for entry in entries.flatten() {
                let stale = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .map(|when| when.elapsed().map(|age| age > hour).unwrap_or(false))
                    .unwrap_or(false);
                if stale {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let mine = root.join(format!("run-{}", std::process::id()));
        std::fs::create_dir_all(&mine).expect("the per-run directory must be creatable");
        mine
    }

    /// Cross-compile the fixture, or say why not.
    ///
    /// One `rustc` invocation, no cargo and no dependency — the same shape
    /// `wow64_host_oracle.rs` uses, and it takes well under a second.
    fn build_fixture(directory: &Path) -> Result<PathBuf, String> {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("win32_fixture")
            .join("callee32.rs");
        let dll = directory.join("callee32.dll");

        let output = Command::new("rustc")
            .args(["--edition", "2024"])
            .args(["--target", "i686-pc-windows-msvc"])
            .args(["--crate-type", "cdylib"])
            .arg("-O")
            // No PDB: `-C debuginfo=0` alone still leaves one beside the DLL on
            // this toolchain; `/DEBUG:NONE` is what stops the MSVC linker
            // emitting it. Measured by the WoW64 wave, not assumed.
            .args(["-C", "debuginfo=0"])
            .args(["-C", "link-arg=/DEBUG:NONE"])
            .arg(&source)
            .arg("-o")
            .arg(&dll)
            .output()
            .map_err(|error| format!("rustc could not be run at all: {error}"))?;

        if !output.status.success() {
            return Err(format!(
                "rustc could not build the 32-bit fixture for i686-pc-windows-msvc, so there is \
                 no compiler-emitted 32-bit code to compare against. `rustup target add \
                 i686-pc-windows-msvc` for this repo's pinned toolchain is what it wants. rustc \
                 exited {} and said:\n{}{}",
                output.status,
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout),
            ));
        }
        Ok(dll)
    }

    /// Every exported name in the mapped image, to its RVA.
    ///
    /// Parsed here rather than asked of `PeSymbolizer`, which answers the other
    /// direction (address to name) and would need a whole process to do it.
    /// Reading an export table is not the thing under test; it is how the test
    /// finds what to run.
    fn exports(image: &PeImage) -> HashMap<String, u32> {
        let bytes = image.image().to_flat();
        let read32 = |rva: u32| -> u32 {
            let at = rva as usize;
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("inside the image"))
        };
        let read16 = |rva: u32| -> u16 {
            let at = rva as usize;
            u16::from_le_bytes(bytes[at..at + 2].try_into().expect("inside the image"))
        };

        let (directory, _size) = image
            .data_directory(0)
            .expect("the fixture is a cdylib and has an export directory");
        let names = read32(directory + 32);
        let ordinals = read32(directory + 36);
        let functions = read32(directory + 28);
        let count = read32(directory + 24);

        let mut map = HashMap::new();
        for index in 0..count {
            let name_rva = read32(names + 4 * index);
            let start = name_rva as usize;
            let end = start + bytes[start..].iter().position(|&b| b == 0).unwrap_or(0);
            let name = String::from_utf8_lossy(&bytes[start..end]).into_owned();
            let ordinal = read16(ordinals + 2 * index);
            map.insert(name, read32(functions + 4 * u32::from(ordinal)));
        }
        map
    }

    /// The fixture, built and mapped once for the whole test binary.
    struct Fixture {
        /// The image as [`PeImage`] mapped it: sections at their RVAs, base
        /// relocations applied for [`base`](Self::base). The **same bytes** go
        /// into this process and into every guest, which is what makes the two
        /// runs comparable at all.
        mapped: Vec<u8>,
        /// The address the image is mapped at, in **both** worlds: this
        /// process, and every guest below. One address rather than two because
        /// 32-bit code addresses its own statics absolutely — there is no
        /// RIP-relative form — so the same bytes at two addresses would be two
        /// different programs.
        base: u64,
        exports: HashMap<String, u32>,
        /// The values the drivers pass, read out of the image's own exported
        /// data rather than written down a second time here.
        arguments: [u32; 8],
        double: f64,
        float: f32,
    }

    impl Fixture {
        fn address_of(&self, name: &str) -> u64 {
            self.base
                + u64::from(
                    *self
                        .exports
                        .get(name)
                        .unwrap_or_else(|| panic!("the fixture must export `{name}`")),
                )
        }
    }

    static FIXTURE: OnceLock<Result<Fixture, String>> = OnceLock::new();

    fn fixture() -> Result<&'static Fixture, &'static str> {
        match FIXTURE.get_or_init(build_and_map) {
            Ok(fixture) => Ok(fixture),
            Err(reason) => Err(reason.as_str()),
        }
    }

    fn build_and_map() -> Result<Fixture, String> {
        let directory = scratch_directory();
        let dll = build_fixture(&directory)?;
        let file = std::fs::read(&dll).map_err(|error| format!("reading the fixture: {error}"))?;

        // The preferred base first, so the usual run needs no relocation at
        // all. If something in this process already owns it, `PeImage::load_at`
        // moves the image and both worlds get the moved bytes — which is
        // correct, and is also why the emulated side loads with `open_at` and
        // the same number.
        let preferred = PeImage::load(&file)
            .map_err(|error| format!("the fixture is not a loadable PE: {error}"))?
            .preferred_base();
        let size = PeImage::load(&file).unwrap().size_of_image() as usize;

        let mut chosen = None;
        for candidate in [preferred, 0x2000_0000, 0x3000_0000, 0x4000_0000] {
            // SAFETY: a plain reservation at a chosen address. Failure is a
            // null return, not a fault.
            let got = unsafe {
                win32::VirtualAlloc(
                    candidate as *mut c_void,
                    size,
                    win32::MEM_COMMIT | win32::MEM_RESERVE,
                    win32::PAGE_EXECUTE_READWRITE,
                )
            };
            if got as u64 == candidate {
                chosen = Some(candidate);
                break;
            }
        }
        let base = chosen.ok_or_else(|| {
            "no address below 4 GiB could be reserved for the fixture image, so the native run \
             has nowhere to put 32-bit code it can reach"
                .to_string()
        })?;

        let image = PeImage::load_at(&file, base)
            .map_err(|error| format!("mapping the fixture at {base:#x}: {error}"))?;
        let mapped = image.image().to_flat();
        // SAFETY: `mapped` is exactly `size_of_image()` bytes and the
        // reservation above is that long, committed and writable.
        unsafe {
            std::ptr::copy_nonoverlapping(mapped.as_ptr(), base as *mut u8, mapped.len());
            win32::FlushInstructionCache(
                win32::GetCurrentProcess(),
                base as *const c_void,
                mapped.len(),
            );
        }

        let exports = exports(&image);
        let read_u32 = |name: &str| -> u32 {
            let rva = exports[name] as usize;
            u32::from_le_bytes(mapped[rva..rva + 4].try_into().unwrap())
        };
        let arguments_rva = exports["ARGUMENTS"] as usize;
        let mut arguments = [0u32; 8];
        for (index, slot) in arguments.iter_mut().enumerate() {
            let at = arguments_rva + 4 * index;
            *slot = u32::from_le_bytes(mapped[at..at + 4].try_into().unwrap());
        }
        let double_rva = exports["DOUBLE_ARGUMENT"] as usize;
        let double = f64::from_le_bytes(mapped[double_rva..double_rva + 8].try_into().unwrap());
        let float = f32::from_bits(read_u32("FLOAT_ARGUMENT"));

        Ok(Fixture {
            mapped: mapped.to_vec(),
            base,
            exports,
            arguments,
            double,
            float,
        })
    }

    // -----------------------------------------------------------------------
    // The native side: a compatibility-mode excursion that calls one
    // zero-argument `extern "C"` driver and reports what it returned.
    // -----------------------------------------------------------------------

    /// Offsets inside the excursion's own low region.
    const OFF_FAR_PTR: usize = 0x0000;
    const OFF_ENTRY: usize = 0x0010;
    const OFF_BODY32: usize = 0x0400;
    const OFF_TRAMPOLINE: usize = 0x0800;
    const OFF_DATA: usize = 0x1000;
    /// Top of the excursion's private 32-bit stack, 16-byte aligned.
    const OFF_COMPAT_STACK: usize = 0x8000;
    const REGION_SIZE: usize = 0x8000;

    /// Data slots, as offsets from `OFF_DATA`.
    const D_TARGET: i32 = 0x00;
    const D_EAX: i32 = 0x08;
    const D_EDX: i32 = 0x0c;
    const D_ST0: i32 = 0x10;
    const D_HOST: i32 = 0x20;
    const D_HOST_XMM: i32 = 0x80;
    const D_HOST_MXCSR: i32 = 0x180;

    /// The 64-bit registers the excursion has to put back, as `(register,
    /// slot)`. RSP is first because the trampoline restores it before anything
    /// else.
    struct Excursion {
        region: u64,
    }

    static EXCURSION: OnceLock<Option<Excursion>> = OnceLock::new();

    fn excursion() -> Option<&'static Excursion> {
        EXCURSION.get_or_init(build_excursion).as_ref()
    }

    fn build_excursion() -> Option<Excursion> {
        let mut region = 0u64;
        for candidate in (0x5000_0000u64..0x7000_0000).step_by(0x10_0000) {
            // SAFETY: a reservation at a chosen address; failure is null.
            let got = unsafe {
                win32::VirtualAlloc(
                    candidate as *mut c_void,
                    REGION_SIZE + 0x1000,
                    win32::MEM_COMMIT | win32::MEM_RESERVE,
                    win32::PAGE_EXECUTE_READWRITE,
                )
            };
            if got as u64 == candidate {
                region = candidate;
                break;
            }
        }
        if region == 0 {
            return None;
        }

        let data = region + OFF_DATA as u64;
        let stack_top = (region + OFF_COMPAT_STACK as u64) & !0xf;

        let mut far_pointer = Vec::with_capacity(6);
        far_pointer.extend_from_slice(&((region + OFF_BODY32 as u64) as u32).to_le_bytes());
        far_pointer.extend_from_slice(&COMPAT32_CS.to_le_bytes());

        let entry = entry_stub(
            region + OFF_ENTRY as u64,
            region + OFF_FAR_PTR as u64,
            data,
            stack_top,
        );
        let body = body32_stub(
            region + OFF_BODY32 as u64,
            data,
            region + OFF_TRAMPOLINE as u64,
        );
        let back = trampoline_stub(region + OFF_TRAMPOLINE as u64, data);

        for (offset, limit, bytes, what) in [
            (OFF_FAR_PTR, OFF_ENTRY, &far_pointer, "far pointer"),
            (OFF_ENTRY, OFF_BODY32, &entry, "64-bit prologue"),
            (OFF_BODY32, OFF_TRAMPOLINE, &body, "32-bit body"),
            (OFF_TRAMPOLINE, OFF_DATA, &back, "64-bit trampoline"),
        ] {
            assert!(
                bytes.len() <= limit - offset,
                "the {what} is {} bytes and its slot is {}",
                bytes.len(),
                limit - offset
            );
            // SAFETY: writing into the region reserved above, inside its own
            // slot, whose size was just asserted.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    (region + offset as u64) as *mut u8,
                    bytes.len(),
                );
            }
        }
        // SAFETY: flushing the region just written.
        unsafe {
            win32::FlushInstructionCache(
                win32::GetCurrentProcess(),
                region as *const c_void,
                REGION_SIZE,
            );
        }

        Some(Excursion { region })
    }

    /// The 64-bit prologue: put everything the Win64 ABI says this function
    /// must preserve somewhere no 32-bit write can reach, move to a stack a
    /// 32-bit ESP can name, and leave long mode.
    ///
    /// The stack switch is not optional. In compatibility mode only ESP is
    /// consulted, so the host's RSP — far above 4 GiB — would become its own
    /// truncated low half, which is not the stack and is usually not mapped.
    fn entry_stub(at: u64, far_pointer: u64, data: u64, stack_top: u64) -> Vec<u8> {
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, data).unwrap();
        for (index, register) in [rbx, rbp, rsi, rdi, rsp, r12, r13, r14, r15]
            .into_iter()
            .enumerate()
        {
            a.mov(qword_ptr(rax + (D_HOST + 8 * index as i32)), register)
                .unwrap();
        }
        for (index, register) in [
            xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15,
        ]
        .into_iter()
        .enumerate()
        {
            a.movups(
                xmmword_ptr(rax + (D_HOST_XMM + 16 * index as i32)),
                register,
            )
            .unwrap();
        }
        a.stmxcsr(dword_ptr(rax + D_HOST_MXCSR)).unwrap();
        a.mov(rsp, stack_top).unwrap();

        let mut bytes = a.assemble(at).unwrap();
        // `jmp far ptr [rip+disp32]` — `FF /5` through the `m16:32` pointer.
        // `code_asm` has no far-jump mnemonic; these are the bytes
        // `remu64/tests/differential/oracle.rs` measured its excursion with.
        bytes.extend_from_slice(&[0xFF, 0x2D]);
        let next = at + bytes.len() as u64 + 4;
        bytes.extend_from_slice(&((far_pointer as i64 - next as i64) as i32).to_le_bytes());
        bytes
    }

    /// The 32-bit body: call the driver whose address is in the target slot,
    /// record the three registers a 32-bit return can arrive in, and go back.
    ///
    /// It places no arguments, and that is the whole point — the driver is a
    /// zero-argument `extern "C"` function, so every argument in this
    /// comparison is placed by MSVC's own call sequence inside it.
    fn body32_stub(at: u64, data: u64, trampoline: u64) -> Vec<u8> {
        let data = data as u32;
        let mut a = CodeAssembler::new(32).unwrap();
        a.call(dword_ptr(data.wrapping_add(D_TARGET as u32)))
            .unwrap();
        a.mov(dword_ptr(data.wrapping_add(D_EAX as u32)), eax)
            .unwrap();
        a.mov(dword_ptr(data.wrapping_add(D_EDX as u32)), edx)
            .unwrap();
        // A `double` return arrives in ST(0). For every other return type the
        // x87 stack is empty and this stores the indefinite value with the
        // (masked) invalid-operation flag set, which the `fninit` after it
        // clears — the driver's return type decides which slot the case reads.
        a.fstp(qword_ptr(data.wrapping_add(D_ST0 as u32))).unwrap();
        a.fninit().unwrap();

        let mut bytes = a.assemble(at).unwrap();
        // `push 0x33; push <trampoline>; retf` — back to long mode through the
        // 64-bit code selector. Byte for byte the sequence the measured
        // excursion in `remu64` uses.
        bytes.extend_from_slice(&[0x6A, 0x33, 0x68]);
        bytes.extend_from_slice(&(trampoline as u32).to_le_bytes());
        bytes.push(0xCB);
        bytes
    }

    /// Where the `retf` lands: undo the prologue.
    ///
    /// RSP arrives as the excursion's ESP zero-extended — a real address, but
    /// not this process's stack — so nothing here may touch the stack until it
    /// has been put back, and nothing does.
    fn trampoline_stub(at: u64, data: u64) -> Vec<u8> {
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, data).unwrap();
        a.mov(rsp, qword_ptr(rax + (D_HOST + 8 * 4))).unwrap();
        // The 32-bit code may have left DF set; the Rust ABI assumes it clear,
        // and DF survives the mode switch.
        a.cld().unwrap();
        for (index, register) in [rbx, rbp, rsi, rdi].into_iter().enumerate() {
            a.mov(register, qword_ptr(rax + (D_HOST + 8 * index as i32)))
                .unwrap();
        }
        for (index, register) in [r12, r13, r14, r15].into_iter().enumerate() {
            a.mov(register, qword_ptr(rax + (D_HOST + 8 * (5 + index as i32))))
                .unwrap();
        }
        for (index, register) in [
            xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15,
        ]
        .into_iter()
        .enumerate()
        {
            a.movups(
                register,
                xmmword_ptr(rax + (D_HOST_XMM + 16 * index as i32)),
            )
            .unwrap();
        }
        a.ldmxcsr(dword_ptr(rax + D_HOST_MXCSR)).unwrap();
        a.ret().unwrap();
        a.assemble(at).unwrap()
    }

    /// What a native run of one driver produced.
    #[derive(Debug, Clone, Copy, PartialEq)]
    struct NativeResult {
        eax: u32,
        edx: u32,
        st0: f64,
    }

    impl NativeResult {
        fn pair(self) -> u64 {
            u64::from(self.eax) | u64::from(self.edx) << 32
        }
    }

    /// Serialises the excursion. **Not a tidiness measure.**
    ///
    /// The stub is compiled once and its data region is shared: one target
    /// slot, one set of result slots, and — the dangerous one — **one save area
    /// for the calling thread's RSP and callee-saved registers**. `cargo test`
    /// runs this binary's tests on several threads, so two of them entering the
    /// excursion at once would have the second overwrite the first's saved RSP
    /// and the first would then `ret` onto the second thread's stack. That is
    /// not a failed assertion, it is an unrecoverable process. Compiling a stub
    /// per thread would be the alternative; one lock is cheaper and the whole
    /// excursion is ~53 ns.
    static IN_EXCURSION: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Run `driver` — a zero-argument `extern "C"` function in the fixture — on
    /// this CPU, in compatibility mode.
    ///
    /// **The caller must have established [`host_supports_the_excursion`]
    /// first.** A far jump through a selector that is absent, or that describes
    /// a 64-bit or a data segment, faults inside the stub, and a fault there
    /// takes the process down rather than failing a test — the same contract
    /// `remu64`'s Mode32 oracle has.
    fn run_natively(excursion: &Excursion, driver: u64) -> NativeResult {
        // Held for the whole of the call, including the register save and
        // restore either side of it. `unwrap_or_else` rather than `unwrap`
        // because a panic in another case must not turn every later case into
        // a poisoned-mutex failure that hides what actually broke.
        let _serialised = IN_EXCURSION
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let data = excursion.region + OFF_DATA as u64;
        // SAFETY: `data` is inside the committed region built above, the
        // target slot is a `u32` the 32-bit body reads with an indirect call,
        // and `driver` is the address of a real 32-bit function in the mapped
        // fixture. The entry stub saves and restores every register the Win64
        // ABI requires this call to preserve.
        unsafe {
            ((data + D_TARGET as u64) as *mut u32).write(driver as u32);
            ((data + D_EAX as u64) as *mut u32).write(0);
            ((data + D_EDX as u64) as *mut u32).write(0);
            ((data + D_ST0 as u64) as *mut u64).write(0);

            let stub: extern "C" fn() = std::mem::transmute(excursion.region + OFF_ENTRY as u64);
            stub();

            NativeResult {
                eax: ((data + D_EAX as u64) as *const u32).read(),
                edx: ((data + D_EDX as u64) as *const u32).read(),
                st0: f64::from_bits(((data + D_ST0 as u64) as *const u64).read()),
            }
        }
    }

    // -----------------------------------------------------------------------
    // The emulated side.
    // -----------------------------------------------------------------------

    /// A 32-bit guest with nothing in it but the fixture image.
    ///
    /// **Not [`PeProcess`].** When this oracle was written that layer refused a
    /// PE32 image on purpose — a 32-bit TEB and sub-4 GiB trampolines were
    /// production item X6, since landed, so `PeProcess` loads PE32 today and
    /// `win32_join_oracle.rs` runs functions through it. This file stays on
    /// the narrower footing on purpose: what the ABI comparison needs is **the
    /// bytes**, mapped by `PeImage` — Stage 5's own loader, whose output
    /// matches Windows byte for byte per `pe_image_host_oracle.rs` — placed in
    /// a `Mode32` guest at the same address this process mapped them at. The
    /// architecture this reports is what makes the engine `Mode32` and the
    /// address-space bands 32-bit.
    struct FixtureProcess;

    impl rdex::ProcessTrait for FixtureProcess {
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
            Ok(std::sync::Arc::new(remu64::memory::OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> anyhow::Result<u64> {
            Ok(0x7020_0000)
        }
        fn get_architecture(&self) -> rdex::ProcessArchitecture {
            rdex::ProcessArchitecture::X86
        }
    }

    /// Call `callee` under `remu64` in `Mode32`, through the real
    /// `execute_win32_function` path — which is also where the `ret imm16`
    /// check happens.
    fn run_emulated(
        fixture: &Fixture,
        callee: &str,
        abi: Abi,
        args: Vec<Win32Argument>,
        return_kind: ReturnKind,
    ) -> (Win32CallOutcome, Option<Vec<u8>>) {
        use remu64::Permission;
        use remu64::memory::MemoryTrait as _;

        let process = FixtureProcess;
        let mut executor =
            FunctionExecutor::new(&process).expect("a 32-bit executor for a 32-bit image");
        let size = fixture.mapped.len().next_multiple_of(0x1000);
        executor
            .vm_context
            .engine
            .memory
            .map(fixture.base, size, Permission::ALL)
            .expect("the fixture image's address range is clear of every band");
        executor
            .vm_context
            .engine
            .memory
            .write(fixture.base, &fixture.mapped)
            .expect("the image was just mapped");
        let outcome = executor
            .execute_win32_function(fixture.address_of(callee), abi, args, return_kind)
            .unwrap_or_else(|error| panic!("running `{callee}` under the emulator: {error}"));
        let returned = match return_kind {
            ReturnKind::ViaHiddenPointer { .. } => Some(
                executor
                    .read_return_struct()
                    .expect("a hidden-pointer call leaves a block to read"),
            ),
            _ => None,
        };
        (outcome, returned)
    }

    /// The four 32-bit values of a 16-byte aggregate, summed — the same
    /// reduction the fixture's drivers apply to the struct they get back, so
    /// the two sides produce one comparable number. Arithmetic, not ABI: a
    /// misplaced argument changes the fields themselves.
    fn reduce_wide(bytes: &[u8]) -> u32 {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_le_bytes(*chunk))
            .fold(0u32, u32::wrapping_add)
    }

    /// The gate every case below opens with.
    fn ready() -> Option<(&'static Fixture, &'static Excursion)> {
        let fixture = match fixture() {
            Ok(fixture) => fixture,
            Err(reason) => {
                oracle_check(false, strict(), reason);
                return None;
            }
        };
        if !oracle_check(
            host_supports_the_excursion(),
            strict(),
            "far-jump into a 32-bit user code segment at selector 0x23, so compiler-emitted \
             32-bit code cannot be run on this CPU as the reference",
        ) {
            return None;
        }
        let excursion = match excursion() {
            Some(excursion) => excursion,
            None => {
                oracle_check(
                    false,
                    strict(),
                    "reserve a region below 4 GiB for the excursion stub",
                );
                return None;
            }
        };
        Some((fixture, excursion))
    }

    // -----------------------------------------------------------------------
    // The comparisons.
    // -----------------------------------------------------------------------

    /// One case's two answers, plus the two numbers the callee's own bytes have
    /// an opinion about.
    struct Comparison {
        callee: &'static str,
        /// What the compiler-emitted caller produced on this CPU.
        native: u64,
        /// What `setup_win32_call` plus `remu64` produced.
        emulated: u64,
        /// The argument area this call built, as
        /// `MarshalledWin32Call::expected_callee_pop`.
        expected_pop: u64,
    }

    /// The immediate on the callee's own `ret`, decoded out of the mapped
    /// image: the **compiler's** statement of how big it thinks its argument
    /// area is, fixed when the fixture was compiled.
    ///
    /// `None` for a `ret` with no immediate, which is what `__cdecl` emits.
    fn callee_ret_immediate(fixture: &Fixture, callee: &str) -> Option<u32> {
        use iced_x86::{Decoder, DecoderOptions, FlowControl};
        let entry = fixture.address_of(callee);
        // SAFETY: the fixture image is mapped, committed and readable at
        // `base`, and this stays inside it.
        let window = unsafe {
            std::slice::from_raw_parts(
                entry as *const u8,
                256.min((fixture.base + 0x3000 - entry) as usize),
            )
        };
        let mut decoder = Decoder::with_ip(32, window, entry, DecoderOptions::NONE);
        for instruction in &mut decoder {
            if instruction.flow_control() == FlowControl::Return {
                return (instruction.op_count() > 0).then(|| instruction.immediate32());
            }
            assert!(
                instruction.flow_control() == FlowControl::Next,
                "the fixture's `{callee}` is not straight-line code ({instruction}); this oracle \
                 reads the terminating `ret` by decoding forward"
            );
        }
        panic!("no `ret` within {} bytes of `{callee}`", window.len());
    }

    /// The five cases whose callee returns a `u32` in EAX.
    fn compare_u32(
        fixture: &Fixture,
        excursion: &Excursion,
        driver: &'static str,
        callee: &'static str,
        abi: Abi,
        args: Vec<Win32Argument>,
    ) -> Comparison {
        let native = run_natively(excursion, fixture.address_of(driver));
        let (outcome, _) = run_emulated(fixture, callee, abi, args, ReturnKind::InRegister);
        Comparison {
            callee,
            native: u64::from(native.eax),
            emulated: u64::from(outcome.eax),
            expected_pop: outcome.marshalled.expected_callee_pop,
        }
    }

    fn case_stdcall_four_integers(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        compare_u32(
            fixture,
            excursion,
            "drive_stdcall_four_integers",
            "stdcall_four_integers",
            Abi::Stdcall32,
            fixture.arguments[0..4]
                .iter()
                .map(|&value| Win32Argument::Integer(value))
                .collect(),
        )
    }

    /// A `double` in the middle of a `__stdcall` argument list: two slots, on
    /// the stack, with no SSE register anywhere in sight.
    fn case_stdcall_integer_double_integer(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        compare_u32(
            fixture,
            excursion,
            "drive_stdcall_integer_double_integer",
            "stdcall_integer_double_integer",
            Abi::Stdcall32,
            vec![
                Win32Argument::Integer(fixture.arguments[0]),
                Win32Argument::Double(fixture.double),
                Win32Argument::Integer(fixture.arguments[1]),
            ],
        )
    }

    /// A `float` is four bytes of its own, not a widened `double`.
    fn case_cdecl_float_integer(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        compare_u32(
            fixture,
            excursion,
            "drive_cdecl_float_integer",
            "cdecl_float_integer",
            Abi::Cdecl32,
            vec![
                Win32Argument::Float(fixture.float),
                Win32Argument::Integer(fixture.arguments[2]),
            ],
        )
    }

    /// The cursor. The `double` is ineligible, so the two integers behind it
    /// take ECX and EDX — a bank indexed by position would put the first
    /// integer in EDX and give ECX to nobody.
    fn case_fastcall_double_then_integers(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        compare_u32(
            fixture,
            excursion,
            "drive_fastcall_double_then_integers",
            "fastcall_double_then_integers",
            Abi::Fastcall32,
            vec![
                Win32Argument::Double(fixture.double),
                Win32Argument::Integer(fixture.arguments[3]),
                Win32Argument::Integer(fixture.arguments[4]),
                Win32Argument::Integer(fixture.arguments[5]),
            ],
        )
    }

    /// The same convention with nothing ineligible in it, which is what makes
    /// the case above a measurement of the cursor rather than of the bank.
    fn case_fastcall_four_integers(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        compare_u32(
            fixture,
            excursion,
            "drive_fastcall_four_integers",
            "fastcall_four_integers",
            Abi::Fastcall32,
            fixture.arguments[4..8]
                .iter()
                .map(|&value| Win32Argument::Integer(value))
                .collect(),
        )
    }

    /// An aggregate passed **by value**: sixteen bytes copied inline into the
    /// argument area, with an integer behind it that moves if the struct is
    /// given the wrong number of slots.
    ///
    /// The bytes are assembled here from the same exported values the driver
    /// reads, in declaration order — which is the one thing this case takes on
    /// trust, and it is a `#[repr(C)]` struct of four `u32`s.
    fn case_stdcall_takes_wide(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        let mut bytes = Vec::with_capacity(16);
        for value in &fixture.arguments[0..4] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        compare_u32(
            fixture,
            excursion,
            "drive_stdcall_takes_wide",
            "stdcall_takes_wide",
            Abi::Stdcall32,
            vec![
                Win32Argument::Aggregate(bytes),
                Win32Argument::Integer(fixture.arguments[4]),
            ],
        )
    }

    /// An `__int64` return: the EDX:EAX pair, which Win64 has no equivalent of
    /// and `setup_fastcall` refuses.
    fn case_stdcall_returns_int64(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        let native = run_natively(excursion, fixture.address_of("drive_stdcall_returns_int64"));
        let (outcome, _) = run_emulated(
            fixture,
            "stdcall_returns_int64",
            Abi::Stdcall32,
            vec![
                Win32Argument::Integer(fixture.arguments[0]),
                Win32Argument::Integer(fixture.arguments[1]),
            ],
            ReturnKind::InRegisterPair,
        );
        Comparison {
            callee: "stdcall_returns_int64",
            native: native.pair(),
            emulated: outcome.return_pair(),
            expected_pop: outcome.marshalled.expected_callee_pop,
        }
    }

    /// A `double` return: ST(0), because 32-bit MSVC has no SSE return
    /// register. Compared as bits, so a NaN or a sign difference is a
    /// difference.
    fn case_stdcall_returns_double(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        let native = run_natively(
            excursion,
            fixture.address_of("drive_stdcall_returns_double"),
        );
        let (outcome, _) = run_emulated(
            fixture,
            "stdcall_returns_double",
            Abi::Stdcall32,
            vec![
                Win32Argument::Integer(fixture.arguments[2]),
                Win32Argument::Double(fixture.double),
            ],
            ReturnKind::OnFpuStack,
        );
        Comparison {
            callee: "stdcall_returns_double",
            native: native.st0.to_bits(),
            emulated: outcome.st0.to_bits(),
            expected_pop: outcome.marshalled.expected_callee_pop,
        }
    }

    /// A 16-byte aggregate return under `__stdcall`: the hidden pointer is the
    /// first stack slot and the callee pops it with everything else.
    fn case_stdcall_returns_wide(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        let native = run_natively(excursion, fixture.address_of("drive_stdcall_returns_wide"));
        let (outcome, block) = run_emulated(
            fixture,
            "stdcall_returns_wide",
            Abi::Stdcall32,
            vec![
                Win32Argument::Integer(fixture.arguments[0]),
                Win32Argument::Integer(fixture.arguments[3]),
            ],
            ReturnKind::ViaHiddenPointer { size: 16 },
        );
        Comparison {
            callee: "stdcall_returns_wide",
            native: u64::from(native.eax),
            emulated: u64::from(reduce_wide(&block.expect("a hidden-pointer call"))),
            expected_pop: outcome.marshalled.expected_callee_pop,
        }
    }

    /// The same under `__fastcall`, which is where the plan's expectation was
    /// falsified: the pointer is **not** in ECX, both declared arguments keep
    /// their registers, and the callee's `ret 4` pops the pointer's slot alone.
    fn case_fastcall_returns_wide(fixture: &Fixture, excursion: &Excursion) -> Comparison {
        let native = run_natively(excursion, fixture.address_of("drive_fastcall_returns_wide"));
        let (outcome, block) = run_emulated(
            fixture,
            "fastcall_returns_wide",
            Abi::Fastcall32,
            vec![
                Win32Argument::Integer(fixture.arguments[1]),
                Win32Argument::Integer(fixture.arguments[2]),
            ],
            ReturnKind::ViaHiddenPointer { size: 16 },
        );
        Comparison {
            callee: "fastcall_returns_wide",
            native: u64::from(native.eax),
            emulated: u64::from(reduce_wide(&block.expect("a hidden-pointer call"))),
            expected_pop: outcome.marshalled.expected_callee_pop,
        }
    }

    /// Every case, run once, compared twice.
    ///
    /// One test rather than nine because the fixture, its mapping and the
    /// excursion are built once and the cases are cheap; the failure message
    /// names every disagreement rather than only the first.
    ///
    /// Two ratchets, because a harness whose whole population falls into a skip
    /// class and stays green is how this goes wrong:
    ///
    /// - a **floor** on the number of comparisons that actually ran, and
    /// - a **zero cap** on the bucket that means "could not measure" — here,
    ///   any case whose native side did not execute. There is no such bucket
    ///   inside the loop: the excursion either runs or the process is gone, so
    ///   the cap is expressed as the floor being the whole table.
    #[test]
    fn the_marshalling_agrees_with_the_compilers_own_placement() {
        let Some((fixture, excursion)) = ready() else {
            return;
        };

        type Case = fn(&Fixture, &Excursion) -> Comparison;
        let cases: &[Case] = &[
            case_stdcall_four_integers,
            case_stdcall_integer_double_integer,
            case_cdecl_float_integer,
            case_fastcall_double_then_integers,
            case_fastcall_four_integers,
            case_stdcall_takes_wide,
            case_stdcall_returns_int64,
            case_stdcall_returns_double,
            case_stdcall_returns_wide,
            case_fastcall_returns_wide,
        ];

        let mut disagreements = Vec::new();
        let mut compared = 0usize;
        for case in cases {
            let comparison = case(fixture, excursion);
            compared += 1;

            if comparison.native != comparison.emulated {
                disagreements.push(format!(
                    "{}: the compiler-emitted caller produced {:#x} on this CPU and \
                     setup_win32_call produced {:#x} — the two runs executed the *same callee \
                     bytes*, so the difference is where the arguments were put",
                    comparison.callee, comparison.native, comparison.emulated
                ));
            }

            // The free independent check the plan names, made explicit: the
            // immediate the compiler put on the callee's own `ret`, against
            // the argument area this marshaller built. The runtime ESP check
            // inside `execute_win32_function` has already compared the same two
            // numbers dynamically; this compares them against the *encoding*,
            // which is what a caller with no source for the callee would read.
            let immediate =
                u64::from(callee_ret_immediate(fixture, comparison.callee).unwrap_or(0));
            if immediate != comparison.expected_pop {
                disagreements.push(format!(
                    "{}: the callee's own `ret {immediate}` says its argument area is {immediate} \
                     bytes, but this call built {} — a caller/callee disagreement the return \
                     value cannot show",
                    comparison.callee, comparison.expected_pop
                ));
            }
        }

        assert!(
            disagreements.is_empty(),
            "{} of {} 32-bit ABI comparisons disagree with the compiler:\n  {}",
            disagreements.len(),
            compared,
            disagreements.join("\n  ")
        );
        assert_eq!(
            compared,
            cases.len(),
            "every case in the table must have run; a table that ran none would agree with \
             everything"
        );
        assert!(
            compared >= 9,
            "the 32-bit placement oracle must cover at least the ten shapes it was built for, \
             but only {compared} ran"
        );

        eprintln!(
            "win32 placement: {compared} comparisons against compiler-emitted 32-bit code, run \
             on this CPU through a compatibility-mode excursion"
        );
    }

    /// The mutation, and the reason the comparison above is a check rather than
    /// a coincidence: put one argument in the wrong place and the two runs must
    /// disagree.
    ///
    /// `__fastcall`'s cursor is the mutation with the least visible symptom —
    /// swapping ECX and EDX changes no count, no stack layout and no `ret`
    /// immediate — so it is the one injected here, by handing the marshaller
    /// the same arguments in the order an *indexed* bank would have used.
    #[test]
    fn a_misplaced_argument_disagrees_with_the_native_run() {
        let Some((fixture, excursion)) = ready() else {
            return;
        };

        let native = run_natively(
            excursion,
            fixture.address_of("drive_fastcall_double_then_integers"),
        );
        let (right, _) = run_emulated(
            fixture,
            "fastcall_double_then_integers",
            Abi::Fastcall32,
            vec![
                Win32Argument::Double(fixture.double),
                Win32Argument::Integer(fixture.arguments[3]),
                Win32Argument::Integer(fixture.arguments[4]),
                Win32Argument::Integer(fixture.arguments[5]),
            ],
            ReturnKind::InRegister,
        );
        assert_eq!(
            right.eax, native.eax,
            "the fixture must agree before a mutation of it means anything"
        );

        // The two register arguments swapped — what a bank indexed by position
        // would produce once the ineligible `double` had been skipped.
        let (swapped, _) = run_emulated(
            fixture,
            "fastcall_double_then_integers",
            Abi::Fastcall32,
            vec![
                Win32Argument::Double(fixture.double),
                Win32Argument::Integer(fixture.arguments[4]),
                Win32Argument::Integer(fixture.arguments[3]),
                Win32Argument::Integer(fixture.arguments[5]),
            ],
            ReturnKind::InRegister,
        );
        assert_ne!(
            swapped.eax, native.eax,
            "the callee mixes each argument by a distinct constant, so exchanging two of them \
             must change the answer — if it does not, this comparison could not see a \
             misplacement at all"
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[counts::COMPILED, placement::COMPILED];
