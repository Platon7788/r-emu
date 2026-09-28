//! Workspace maintenance tasks, run as `cargo xtask <task>`.
//!
//! # Why this exists
//!
//! Every green result this project has ever reported rested on someone
//! remembering to type three commands in the right order. `cargo xtask gate`
//! is that memory, written down and executable: it runs the formatter check,
//! then clippy as a hard error, then the whole test suite with the differential
//! oracle's skip turned into a failure — and it stops at the first step that
//! fails, naming it, with a non-zero exit code.
//!
//! # Why a Rust binary and not a shell script
//!
//! This repo is developed on Windows from both PowerShell and Git Bash, and the
//! gate is invoked from a `pre-push` hook, which Git runs under its own bundled
//! `sh`. A script would have to be written for whichever of those three it
//! expected. A binary is the same program in all of them, and — the part that
//! actually mattered here — the decisions it makes can be unit-tested, which is
//! why the step list and the host pre-flight below are pure data and pure
//! functions with tests underneath them rather than a sequence of statements.
//!
//! # Why the pre-flight refuses to run on the wrong host
//!
//! `remu64/tests/differential/` is this project's defining asset, and it is
//! `#![cfg(all(windows, target_arch = "x86_64"))]` with a further `host_has_avx()`
//! check inside. On a host that fails any of those three, it does not report a
//! problem — it reports `ok`, having compared nothing. That is the exact failure
//! `REMU64_REQUIRE_AVX=1` was introduced to prevent, and a gate that can pass
//! without the oracle having run is not a gate. So the pre-flight makes the
//! host's capability an explicit, loud precondition instead of a silent
//! subtraction from coverage.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::Instant;

/// One command in the gate, in the order it runs.
struct Step {
    /// Short name used in the banners and in the failure line.
    name: &'static str,
    /// What this step proves, printed when it fails so the message says why it
    /// mattered and not only that it happened.
    proves: &'static str,
    /// Arguments passed to `cargo`.
    args: &'static [&'static str],
    /// Environment overlaid on the child, on top of the inherited environment.
    env: &'static [(&'static str, &'static str)],
    /// Further `cargo` invocations the step makes after `args` succeeds,
    /// under the same `env`, each of which must succeed for the step to
    /// pass — for a step that proves one thing in two commands (the
    /// feature-configuration step lints the no-rayon shape *and* runs the
    /// test that pins its output equal to the rayon shape's; wave 6 task
    /// 5, fix round 1, L9). Printed after `&&` in the step's line.
    then: &'static [&'static [&'static str]],
}

/// The strict-mode variable of every oracle in the workspace, in one place.
///
/// Each of these turns a host-capability *skip* into a loud failure. They are a
/// named constant rather than a literal inside `GATE` because a second command
/// now needs exactly the same set: `cargo mutants` runs this suite once per
/// mutant, and a mutant scored "caught" by a suite that skipped the differential
/// oracle would be scored for the wrong reason — the same failure as a green
/// gate that skipped it, repeated several hundred times and then written into a
/// checked-in record. One list, two callers, one test below pinning that they
/// agree.
///
/// `RDEX_REQUIRE_WIN64_ORACLE` is carried here rather than left to the
/// pre-flight on purpose. `preflight` already demands x86-64, which happens to
/// make the Win64 oracle's only skip condition unreachable — so the variable is
/// inert today. That is an accident of two independent conditions coinciding,
/// not a guarantee: the moment that oracle's gate grows a term the pre-flight
/// does not check, an unset variable means it skips while the gate stays green.
/// Carrying every strict-mode variable explicitly costs nothing and does not
/// depend on the coincidence holding.
const ORACLE_STRICT_ENV: &[(&str, &str)] = &[
    ("REMU64_REQUIRE_AVX", "1"),
    // `remu64/tests/differential/vex_vector_forms.rs`'s second gate. AVX2 is a
    // separate CPUID bit from AVX, and the 32 gather and `VPMASKMOV` rows that
    // file closes need it where its plain-move rows do not, so a host with one
    // and not the other is told which it is missing.
    ("REMU64_REQUIRE_AVX2", "1"),
    // `remu64/tests/differential/fma.rs`'s gate, and the third CPUID bit of
    // the same family for the same reason: FMA is leaf 1 ECX bit 12, separate
    // from AVX's bit 28, and Sandy Bridge and Ivy Bridge have the second
    // without the first. Unset on such a host, all 96 fused-multiply-add
    // comparisons skip quietly — and until that gate existed they did not skip
    // at all, they executed `#UD` inside the stub.
    ("REMU64_REQUIRE_FMA", "1"),
    ("RDEX_REQUIRE_WIN64_ORACLE", "1"),
    // `rdex/tests/winapi_host_oracle.rs`'s gate, and the one entry here whose
    // skip condition the pre-flight genuinely does not cover: that oracle's
    // reference is this host's own kernel32, so it needs **Windows** as well as
    // x86-64. `preflight` demands the second and says nothing about the first,
    // which is exactly the coincidence the paragraph above warns is not a
    // guarantee. Unset, a Linux CI runner would skip every winapi comparison
    // and still report a green gate.
    ("RDEX_REQUIRE_WINAPI_ORACLE", "1"),
    // `rdex/tests/pe_symbolizer_host_oracle.rs`'s gate, and a Windows-only one
    // for the same reason as the entry above: its reference is this host's own
    // *loader* — `GetProcAddress` over thousands of real exports — which a
    // Linux runner cannot call. Unset there, every export comparison would skip
    // and the gate would still be green.
    ("RDEX_REQUIRE_PE_SYMBOLIZER_ORACLE", "1"),
    // `rdex/tests/pe_image_host_oracle.rs`'s gate, Windows-only for the third
    // time and for the third variant of the same reason: its reference is this
    // host's *memory manager*, asked to map a PE as an image with
    // `LOAD_LIBRARY_AS_IMAGE_RESOURCE`, which is the only implementation of
    // section mapping and base relocation available to compare against. Unset
    // on a Linux runner, every byte comparison would skip and the gate would
    // still be green.
    ("RDEX_REQUIRE_PE_LOAD_ORACLE", "1"),
    // `rdex/tests/minidump_host_oracle.rs`'s gate, Windows-only for the fourth
    // time and the fourth variant of the same reason: its reference is
    // `MiniDumpWriteDump` on this live process — the only writer there is of the
    // format the whole `dumps: yes` claim rests on — plus `GetThreadContext`,
    // `VirtualQuery` and the host's own module list. A Linux runner can call
    // none of them, so unset there every comparison in the dump path would skip
    // and the gate would still be green.
    //
    // **It gates two files, not one**: `rdex/tests/peb_cross_format_oracle.rs`
    // names the same variable for the dump half of the X8 comparison, where a
    // skip loses the whole point of the file — one input format checked out of
    // two. Naming only the first file here is how the second one's skip becomes
    // invisible to whoever is reading this list to decide what the gate proves.
    // Recounted in hardening wave 4, when the second file's private gate joined
    // the first's in `dump_fixture::skip_unless_windows_x64`: still two files,
    // and now one reader — each hands the fixture this name as a `const`, and
    // the fixture is the only `env::var` call. `rdex/tests/api_census.rs`
    // counts both spellings and attributes this variable to both files.
    //
    // On *this* host both files' gate functions are
    // `#[cfg_attr(.., allow(dead_code))]` and so inert, which is deliberate and
    // is sound: the module-level `#[cfg]` has already decided, and each
    // comparison module's `const COMPILED` tie makes its compilation a
    // build-time proof, which is stronger than a runtime variable. (Until wave
    // 4 that sentence was true of only one of the two: the PEB oracle's cases
    // still called its gate at run time, an always-true condition under the
    // `#[cfg]` that had already admitted them.) The variable is what covers the
    // *other* hosts.
    ("RDEX_REQUIRE_MINIDUMP_ORACLE", "1"),
    // `rdex/tests/pe_process_host_oracle.rs`'s gate — Stage 5.6. The **fifth**
    // Windows-only entry (the minidump one above landed in the same batch and
    // also calls itself the fourth; this one is later), and it needs its own name rather than sharing the one
    // above because it asks the host for a *different* mapping: an executable
    // one, via `DONT_RESOLVE_DLL_REFERENCES`, which is the only reference that
    // carries per-section page protections. A host that could serve the
    // image-resource comparison and not this one would otherwise skip the page
    // rights silently, and page rights are the half of 5.6 that
    // `RDEX_REQUIRE_PE_LOAD_ORACLE` explicitly cannot cover.
    ("RDEX_REQUIRE_PE_PROCESS_ORACLE", "1"),
    // `rdex/tests/wow64_host_oracle.rs`'s gate — Stage 6.3, 6.4 and X7. The
    // sixth Windows-only entry, and the first that also needs something
    // `cfg!(windows)` cannot see: the **`i686-pc-windows-msvc` target**, which
    // the file compiles a probe with at test time. A Windows host without it
    // builds nothing, skips all seventeen comparisons, and leaves the 32-bit
    // TEB offsets, the 32-bit thread context and the WoW64 refusal measured
    // against nothing at all — every one of which is a number this crate reads
    // out of a live field either way. That is the skip this name exists to
    // turn into a failure.
    ("RDEX_REQUIRE_WOW64_ORACLE", "1"),
    // `rdex/tests/win32_abi_oracle.rs`'s gate — Stage 6.5, 6.6 and 6.7. The
    // seventh Windows-only entry, and it needs **three** things `cfg!(windows)`
    // cannot see, which is why its skip message names which one is missing:
    // the Windows SDK's x86 import libraries (the only record of the
    // `_Name@N` decoration the 92 `__stdcall` argument counts are checked
    // against), the `i686-pc-windows-msvc` target (there is otherwise no
    // compiler-emitted 32-bit code to compare placement with), and a 32-bit
    // user code segment at selector `0x23` (without it the native half of the
    // comparison cannot be executed at all). Unset, a host missing any of the
    // three would leave the 32-bit ABI measured against nothing while the file
    // reported `ok` — which is the exact claim this stage exists to retire.
    ("RDEX_REQUIRE_WIN32_ABI_ORACLE", "1"),
    // `rdex/tests/win32_join_oracle.rs`'s gate — Task 62, the *join* between
    // the two entries above it: a 32-bit function run out of a PE file and out
    // of a minidump, against a real 32-bit thread. The eighth Windows-only
    // entry, and it needs three things `cfg!(windows)` cannot see, none of
    // which is the same set as the entry above: the `i686-pc-windows-msvc`
    // target (the reference is a fixture cross-compiled at test time), the
    // ability to **start a WoW64 child process** (the reference is that
    // process, because a compatibility-mode excursion inside this 64-bit one
    // cannot read `FS` — measured), and a `dbghelp` that writes a
    // **full-memory** dump (a `MiniDumpNormal` one carries no code, so every
    // dump comparison fails at the callee's entry). Unset, a host missing any
    // of the three would leave "runs 32-bit code out of a file or a dump" an
    // inference from two proven halves again, while the file reported `ok`.
    ("RDEX_REQUIRE_WIN32_JOIN_ORACLE", "1"),
    // `rdex/tests/api_census.rs`'s gate — Task 66. Not a host-capability
    // variable like the eight above it: it turns "the sibling test binaries are
    // not built, or are older than the source they were built from, or this is
    // not a Windows x86-64 host" into a failure instead of a printed skip. The
    // step that sets it runs `cargo test --workspace`, so it has every sibling.
    ("RDEX_REQUIRE_API_CENSUS", "1"),
    // `rdex/tests/structure_census.rs`'s gate — hardening wave 2, task 3. The
    // inventory of which PE data directories and minidump streams rdex reads,
    // compares, refuses or ignores, with a cap on `ignored`. Its presence
    // counts read System32 and call MiniDumpWriteDump, so on any other host the
    // caps are not checked; unset, that would be a printed skip under a green
    // run, which is the one thing a census must not be allowed to do.
    ("RDEX_REQUIRE_STRUCTURE_CENSUS", "1"),
    // `rdex/tests/pe_exception_host_oracle.rs`'s gate — hardening wave 3,
    // task 4. Windows-only for the same reason as the PE oracles above it: its
    // reference is this host's own unwinder, `RtlLookupFunctionTable` and
    // `RtlLookupFunctionEntry` on a really mapped module, which nothing but
    // Windows can be asked for. Unset on a Linux runner, every `.pdata`
    // comparison would skip and the gate would still be green.
    ("RDEX_REQUIRE_PE_EXCEPTION_ORACLE", "1"),
    // `rdex/tests/minidump_streams_host_oracle.rs`'s gate — hardening wave 3,
    // task 5. Windows-only like the minidump oracle above: it names this
    // thread with `SetThreadDescription`, loads and frees a DLL, and asks
    // `MiniDumpWriteDump` for the dump whose thread-name and unloaded-module
    // streams it then reads back. Unset on a Linux runner, both comparisons
    // would skip under a green gate.
    ("RDEX_REQUIRE_MINIDUMP_STREAMS_ORACLE", "1"),
    // `rdex/tests/minidump_exception_host_oracle.rs`'s gate — hardening wave 3,
    // task 6. Windows-only for the same reason, one step further: the dump is
    // written from inside a vectored exception handler that `RaiseException`
    // reached, so the exception stream compared is one this process raised.
    ("RDEX_REQUIRE_MINIDUMP_EXCEPTION_ORACLE", "1"),
    // `rdex/tests/pe_certificates_host_oracle.rs`'s gate — hardening wave 4,
    // task 4. Windows-only for the same reason as the PE oracles above it:
    // its reference is this host's own `imagehlp` — `ImageEnumerateCertificates`
    // and its two per-entry siblings — walking the attribute certificate
    // table of shipped System32 images and of a two-entry fixture written to
    // disk, which nothing but Windows can be asked for. Unset on a Linux
    // runner, every certificate-table comparison would skip and the gate
    // would still be green.
    ("RDEX_REQUIRE_PE_CERTIFICATES_ORACLE", "1"),
    // `rdex/tests/unwind_host_oracle.rs`'s gate — hardening wave 4, task 3.
    // Windows-only for the reason the `.pdata` oracle above is: its reference
    // is this host's own `RtlLookupFunctionEntry`, called on four really
    // mapped `System32` modules at the same addresses the shim is asked about
    // under the emulator. Unset on a Linux runner, every probe would skip and
    // the shim would be measured against nothing while the gate stayed green.
    ("RDEX_REQUIRE_UNWIND_ORACLE", "1"),
    // `rdex/tests/pe_resources_host_oracle.rs`'s gate — hardening wave 4,
    // task 6. Windows-only for the same reason as the PE oracles above it:
    // its reference is this host's own resource loader — `FindResourceW`,
    // `LoadResource`, `SizeofResource`, `LockResource` on really mapped
    // modules and on fixtures it writes and maps — and the language fallback
    // it compares is measured by setting this thread's UI language, which
    // nothing but Windows can be asked to do. Unset on a Linux runner, every
    // resource comparison would skip and the gate would still be green.
    ("RDEX_REQUIRE_PE_RESOURCES_ORACLE", "1"),
    // `rdex/tests/virtual_unwind_host_oracle.rs`'s gate — hardening wave 5,
    // task 1. Windows-only for the reason the two `.pdata` oracles above
    // are: its reference is this host's own `RtlVirtualUnwind`, handed the
    // same synthetic frame as `rdex::unwind::virtual_unwind` on four really
    // mapped `System32` modules and on hand-built `UNWIND_INFO` fixtures,
    // and nothing but Windows can be asked to unwind a frame. Unset on a
    // Linux runner, every register comparison would skip and the unwinder
    // would be measured against nothing while the gate stayed green.
    ("RDEX_REQUIRE_VIRTUAL_UNWIND_ORACLE", "1"),
    // `rdex/tests/seh_host_oracle.rs`'s gate — hardening wave 5, task 3.
    // Windows-only for the strongest form of the reason above: its
    // reference is this host's own exception *dispatcher* —
    // `RtlDispatchException` over a table registered with
    // `RtlAddFunctionTable`, `ntdll`'s real `__C_specific_handler`,
    // `RaiseException`, the vectored-handler list and
    // `SetUnhandledExceptionFilter` — delivering the same hand-assembled
    // faults to the same hand-assembled handlers the emulator delivers them
    // to, and nothing but Windows can be asked to dispatch an exception.
    // Unset on a Linux runner, every record, every handler order and every
    // landing would skip and the dispatcher would be measured against
    // nothing while the gate stayed green. (Its unhandled-filter case also
    // needs no debugger attached, and says so by name under this variable.)
    ("RDEX_REQUIRE_SEH_ORACLE", "1"),
    // `rdex/tests/seh32_host_oracle.rs`'s gate — hardening wave 5, task 6.
    // Its reference is a real 32-bit Windows process: an i686 child built
    // with `rustc --target i686-pc-windows-msvc` from
    // `rdex/tests/win32_fixture/seh32.rs`, whose own `FS:[0]` handlers the
    // host's x86 `RtlDispatchException` and `RtlUnwind` deliver a fault to,
    // and whose same bytes the emulator then runs over the same chain. It
    // needs the `i686-pc-windows-msvc` target installed for the pinned
    // toolchain and a Windows host that can start a WoW64 child; missing
    // either, every record, every handler order and every unwind pass
    // would skip and the 32-bit dispatcher would be measured against
    // nothing while the gate stayed green.
    ("RDEX_REQUIRE_SEH32_ORACLE", "1"),
    // `rdex/tests/loader_parity_oracle.rs`'s gate — hardening wave 5, task 8.
    // Its reference is the Windows loader itself: `LoadLibraryExW` with
    // `DONT_RESOLVE_DLL_REFERENCES` and `GetProcAddress` over every DLL the
    // host loads from `System32` in-process and from `SysWOW64` through an
    // i686 child (`win32_fixture/exports32.rs`, the same source built for
    // both widths), plus the corpus `RDEX_PE_CORPUS` names and fifteen
    // leniency fixtures whose host verdicts are pinned. It is the instrument
    // behind the principle that `rdex` reads every PE structure by the
    // loader's rule rather than `object`'s; unset on a Linux runner, or on a
    // host without the i686 target, every comparison would skip and the
    // parsers would be held to nothing while the gate stayed green.
    ("RDEX_REQUIRE_LOADER_PARITY_ORACLE", "1"),
    // `rdex/tests/cxx_fixture_test.rs`'s gate — wave 6, task 0 (audit
    // decision D2). Its reference is this host's own compilers: `cl.exe`
    // for x64 and x86, found through `cc::windows_registry::find_tool`, and
    // clang for the gnu target, which compile the checked-in C/C++ sources
    // under `rdex/tests/cxx_fixture/src/` into DLLs with PDBs at test time —
    // the ground truth every RTTI, EH, scope-table and jump-table reader of
    // the wave is held to, because we wrote the source. A host without the
    // compilers skips every build by name; unset, that skip is a quiet `ok`
    // and the readers built on those fixtures are measured against nothing.
    ("RDEX_REQUIRE_CXX_FIXTURES", "1"),
    // `rdex/tests/demangle_host_oracle.rs`'s gate — wave 6, task 0 (audit
    // decision D1). Its reference is this host's `dbghelp`
    // (`UnDecorateSymbolName` for MSVC names; for Rust names the host was
    // measured to have no demangler, and the fixture's source is the
    // reference) and the compiled fixtures above, against which the three
    // canonical demangler crates behind `rdex::demangle` are held. Windows-
    // only, and it needs the fixtures; unset on any other host, every
    // comparison would skip and the gate would still be green.
    ("RDEX_REQUIRE_DEMANGLE_ORACLE", "1"),
    // `rdex/tests/pe_seeds_host_oracle.rs`'s gate — wave 6, task 2 (VectRE
    // items 9 and 10a). Its reference is this host's loader and compilers
    // together: `seeds.c` and `seh.c` compiled by `cl.exe` (x64 with
    // `/guard:cf /guard:xfg /guard:ehcont`, x86 with `/guard:cf`) and then
    // **really loaded** with `LoadLibraryW`, so the TLS callbacks the reader
    // lists are the ones the host ran (their counters say so), the CFG,
    // long-jump and EH-continuation tables are the ones the host dispatches
    // the guarded call, the `longjmp` and the `__except` over, and the
    // scope tables are the ones `ntdll!__C_specific_handler` walks; plus
    // seven shipped `System32` DLLs whose TLS arrays are compared with the
    // loaded modules' through the relocation delta. Windows-only, and it
    // needs the compilers; unset on any other host, every table comparison
    // would skip and the gate would still be green.
    ("RDEX_REQUIRE_PE_SEEDS_ORACLE", "1"),
    // `rdex/tests/pe_provenance_host_oracle.rs`'s gate — wave 6, task 4
    // (VectRE items 7, 8, 17; audit D9, D10). Its references are this host's
    // `imagehlp` (`CheckSumMappedFile`), `dbghelp`
    // (`ImageDirectoryEntryToDataEx` on a managed image the loader mapped),
    // `crypt32` and `wintrust` (the digest inside every Authenticode
    // signature, and `WinVerifyTrust` accepting the file), `pefile` (the
    // reference implementation of the import-hash and Rich-header
    // conventions), `dumpbin` (the dynamic value relocation listing) and the
    // D2 fixtures built with and without each mitigation switch. Every one of
    // those is Windows-only or a host tool; unset, each would skip by name and
    // the gate would still be green.
    ("RDEX_REQUIRE_PE_PROVENANCE_ORACLE", "1"),
    // `rdex/tests/pe_cxx_eh_host_oracle.rs`'s gate — wave 6, task 3 (VectRE
    // item 10b; audit D2, D8). Its references are this host's own `cl.exe`
    // (`hierarchy.cpp` and `cxx_eh.cpp` built with `/EHsc`, `/d2FH4-`,
    // `/O2`, `/MT` and for x86), the PDBs' funclet names, `dumpbin
    // /unwindinfo` (Microsoft's own FuncInfo decoder, held field for field),
    // and the four CRT images really loaded and decoded twice. Every one is
    // Windows-only or a host tool; unset, each would skip by name and the
    // gate would still be green.
    ("RDEX_REQUIRE_CXX_EH_ORACLE", "1"),
    // `rdex/tests/apiset_host_oracle.rs`'s gate and `rdex/tests/imports_rebuild_test.rs`'s
    // host legs — wave 6, task 7 (VectRE items 14, 15, 22; audit D11). Its
    // references are this process's own `PEB.ApiSetMap` against
    // `apisetschema.dll`, `LoadLibraryW` + `GetModuleFileNameW` for the
    // contracts, `GetProcAddress` for every forwarder of three system DLLs,
    // a full-memory dump of the process for the `Memory64List` slices and
    // for the imports rebuilt from bound IATs, and the loader snapping a
    // DLL whose import directory `ImportDirectoryBuilder` rebuilt. All of it
    // Windows x86-64; unset elsewhere, every comparison would skip by name
    // and the gate would still be green. One variable for the two files, as
    // `RDEX_REQUIRE_MINIDUMP_ORACLE` is for its two.
    ("RDEX_REQUIRE_APISET_ORACLE", "1"),
    // `rdex/tests/rtti_host_oracle.rs`'s gate — wave 6, task 6 (VectRE item
    // 12). Its references are this host's compilers and their PDBs
    // (`hierarchy.cpp` by `cl.exe` x64 and x86, `itanium_rtti.cpp` by clang
    // for the gnu target: every `??_7`/`??_R*`/`_ZTV`/`_ZTC`/`_ZTT` name the
    // reader computes from the RTTI alone must equal the PDB's), seven
    // shipped System32 DLLs and their SysWOW64 twins (the locator
    // self-checks, floors on classes and vtables per module), a MinGW
    // `libstdc++-6.dll` on the host whose export table names every vtable
    // group, and this test binary's own `&dyn` fat pointers against the
    // Rust vtables recovered from it. Windows-only, and it needs the
    // compilers; unset on any other host, every comparison would skip and
    // the gate would still be green.
    ("RDEX_REQUIRE_RTTI_ORACLE", "1"),
    // `rdex/tests/call_stack_host_oracle.rs` and `hidden_modules_test.rs`'s
    // gate — wave 6, task 8 (VectRE items 19, 20, 21). Its references are
    // this live process: dumps it writes of itself from inside a chain of
    // hand-assembled functions registered with `RtlAddFunctionTable`, held
    // to the host's own `RtlLookupFunctionEntry`/`RtlVirtualUnwind` walk and
    // `RtlCaptureStackBackTrace`; `ntdll.dll`'s image from disk held to a
    // full dump's; a manual map, a stray `MZ` and a loader-list unlink it
    // performs itself. Windows x86-64 only; unset elsewhere every comparison
    // would skip and the gate would still be green. One variable for the
    // task's two files, as `RDEX_REQUIRE_APISET_ORACLE` is for its two.
    ("RDEX_REQUIRE_CALL_STACK_ORACLE", "1"),
    // `rdex/tests/pointer_tables_host_oracle.rs`'s gate — wave 6, task 6b
    // (VectRE item 13). Its references are this test binary's own `&dyn`
    // vtables and function pointers, the compiled fixtures' PDBs, the
    // Windows SDK's COM headers, `combase.dll`, the four sample DLLs'
    // `.pdata`, and the engine executing `switches.c` built by `cl.exe` x64
    // and x86 at `/Od` and `/O2`. Windows-only, and it needs the compilers;
    // unset on any other host, every comparison would skip and the gate
    // would still be green.
    ("RDEX_REQUIRE_POINTER_TABLES_ORACLE", "1"),
    // `rdex/tests/parsed_image_host_oracle.rs`'s gate — task R1 (VectRE
    // request R1, the seed and pointer-table readers over one parsed-image
    // context). Its references are the old readers themselves: every seed,
    // pointer table, diagnostic and error of the new readers is compared with
    // theirs over this host's System32 images (the seed and pointer-table
    // oracles' corpora, kernelbase, ntdll, shell32, mshtml, the function-map
    // oracle's held-out images). Windows x86-64 only; unset elsewhere, the
    // System32 leg would skip and the gate would still be green.
    ("RDEX_REQUIRE_PARSED_IMAGE_ORACLE", "1"),
    // `rdex/tests/function_map_host_oracle.rs`'s gate — wave 6, task 11 (the
    // symbol map without a PDB). Its references are the PDBs of this host's
    // own System32 and SysWOW64 DLLs in the local symbol store (withheld
    // while the map is built, read to measure it), the compiled
    // `hierarchy.cpp` fixtures' full PDBs, and this process's loaded copies
    // of kernel32, ntdll and combase. Windows x86-64 with `pdb-symbols`;
    // unset elsewhere every comparison would skip and the gate would still
    // be green.
    ("RDEX_REQUIRE_FUNCTION_MAP_ORACLE", "1"),
    // `rdex/tests/cancel_latency.rs`'s gate — task R8 (VectRE request R8,
    // cancellation of the long doors). Its inputs are this host's System32
    // `mshtml.dll` and a full-memory dump of the test process with it
    // loaded, written through `dump_fixture` (and, in a release build, the
    // host's largest Chromium image). Windows x86-64 only; unset elsewhere
    // every door's no-partial-result check would skip and the gate would
    // still be green.
    ("RDEX_REQUIRE_CANCEL_ORACLE", "1"),
    // `rdex/tests/clr_metadata_test.rs` and `clr_metadata_host_oracle.rs`'s
    // gate — wave 6, task 12 (managed images, the .NET metadata tables). Its
    // references are the C# fixture's own source, compiled at test time by
    // the Framework `csc.exe`, and `System.Reflection.Metadata` from the
    // host's .NET shared framework, called by a helper `csc.exe` builds and
    // `dotnet` runs, on the fixture and on every assembly the host ships under
    // Framework64 v4.0.30319, Microsoft.NETCore.App and
    // Microsoft.WindowsDesktop.App (and, since task R9 slice T1, every
    // signature of those assemblies against SRM's `SignatureDecoder`; since
    // slice T2, every interop row and every custom-attribute and constant
    // value against SRM's own answers). Unset,
    // a host without `csc.exe` or `dotnet` would skip every comparison and the
    // gate would still be green.
    ("RDEX_REQUIRE_CLR_ORACLE", "1"),
    // `rdex/tests/pe_imports_memory_host_oracle.rs`'s gate — task R2 (VectRE
    // request R2, a dump module's imports read from memory). Its references
    // are full-memory dumps of this process, every System32 module's file on
    // disk read by `read_pe_imports`, a `MiniDumpNormal` dump that holds no
    // module image, and a fixture DLL with no lookup table that the host
    // loader binds and `GetProcAddress` answers for. Windows x86-64 only;
    // unset elsewhere every comparison would skip and the gate would still
    // be green.
    ("RDEX_REQUIRE_PE_IMPORTS_MEMORY_ORACLE", "1"),
    // `rdex/tests/guest_limits_host_oracle.rs`'s gate — wave 6, task H2-CD
    // (guest resource budgets). Its references are this host's own
    // vectored-handler list under a dispatch, its process handle table
    // filled to the limit, and its ETW registration pool, each measured in a
    // child process of the test binary. Windows x86-64 only; unset elsewhere
    // every host probe would skip and the gate would still be green.
    ("RDEX_REQUIRE_GUEST_LIMITS_ORACLE", "1"),
    // `rdex/tests/win32_metadata/mod.rs`'s gate — task R9, slice T0. Every R9
    // leg that reads Microsoft's Win32 and WDK metadata opens it through that
    // module, which returns a file only when its SHA-256 is the pinned one;
    // `rdex/tests/win32_metadata_store.rs` verifies the whole store, and since
    // slice T1 `clr_metadata_host_oracle.rs` decodes every signature of both
    // winmd files against System.Reflection.Metadata, and since slice T2
    // every interop row and attribute value of them. The files
    // are under the Windows SDK licence and are placed by hand, so a clone
    // without them is the normal case off this host, and unset there every
    // metadata leg would skip and the gate would still be green. The
    // pre-flight refuses a missing or wrong store at `[1/N]` as well.
    ("RDEX_REQUIRE_WIN32_METADATA_ORACLE", "1"),
    ("REMU64_REQUIRE_MODE32", "1"),
    ("REMU64_REQUIRE_SSE42", "1"),
    ("REMU64_REQUIRE_AVX512F", "1"),
    // The three the 500-row EVEX.128/256 roster reads. Its gate is per row
    // -- `remu64/tests/differential/evex_forms.rs` derives each row's
    // requirement from `Code::cpuid_features()` -- so each feature needs its
    // own strict-mode name, exactly as SSE4.2, AES, VAES, SHA, PCLMULQDQ and
    // VPCLMULQDQ already have one. A blanket variable could not say which of
    // the four AVX-512 bits a skipped slice was missing.
    ("REMU64_REQUIRE_AVX512VL", "1"),
    ("REMU64_REQUIRE_AVX512BW", "1"),
    ("REMU64_REQUIRE_AVX512DQ", "1"),
    ("REMU64_REQUIRE_PCLMULQDQ", "1"),
    ("REMU64_REQUIRE_VPCLMULQDQ", "1"),
    ("REMU64_REQUIRE_ADX", "1"),
    // The two the BMI1/BMI2 roster reads. Two names rather than one because
    // BMI1 and BMI2 are separate CPUID bits: a host with one and not the other
    // would otherwise be told it was missing something it has.
    ("REMU64_REQUIRE_BMI1", "1"),
    ("REMU64_REQUIRE_BMI2", "1"),
    ("REMU64_REQUIRE_SHA", "1"),
    ("REMU64_REQUIRE_AES", "1"),
    ("REMU64_REQUIRE_VAES", "1"),
    // `remu64/tests/differential/final_forms.rs`'s CX16 gate. Its own name for
    // the same reason every other entry here has one: CX16 is a separate CPUID
    // bit, and a virtual machine can mask it while passing AVX through.
    ("REMU64_REQUIRE_CMPXCHG16B", "1"),
    // `remu64/tests/differential/census.rs`'s `the_population_nothing_checks`
    // gate — P1.15. The one entry in this list that is not about a host
    // capability: that test measures what the crate's **other** test binaries
    // execute by re-running them, so it can only report a number when
    // `cargo test` has built them. Run as `--test differential` alone they do
    // not exist, and the honest answer is "not measured" — which is a skip, and
    // an unset variable makes it a quiet one. The gate's test step runs
    // `--workspace`, so setting it here costs nothing and makes a runner that
    // somehow reaches that step without the siblings say so.
    ("REMU64_REQUIRE_HANDWRITTEN_CENSUS", "1"),
];

/// The gate, in order. First failure wins.
///
/// This list is the requirement, so it is asserted on in the tests below:
/// `fmt` must be `--check` (a gate reports, it does not quietly rewrite the
/// tree under a push), clippy must be `-D warnings` across every target, and
/// the test step must carry [`ORACLE_STRICT_ENV`] — the strict-mode variable of
/// **every** oracle in the workspace.
const GATE: &[Step] = &[
    Step {
        name: "fmt",
        proves: "the tree is formatted",
        args: &["fmt", "--all", "--check"],
        env: &[],
        then: &[],
    },
    Step {
        name: "clippy",
        proves: "no lint fires in any target, tests and examples included",
        args: &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        env: &[],
        then: &[],
    },
    // The one feature configuration in this workspace that the other steps do
    // not build, and therefore the one that would rot.
    //
    // `rdex`'s `pdb-symbols` is on by default, so `--workspace` above never
    // compiles the crate without it — and a `#[cfg]` nobody builds stops
    // compiling and nobody finds out until someone needs it. It is cheap
    // (seconds, one crate) and it is the *publishable* shape of `rdex`: the
    // configuration whose dependency graph contains no git source. See P5.6 and
    // `rdex/Cargo.toml`'s `[features]`.
    //
    // Wave 6 (task 0) gave `rdex` two more features: `parallel` (default on,
    // `rayon`) and `serde` (default off). `--no-default-features` here is
    // therefore also the *no-rayon* shape, and `--features serde` beside it
    // is the one configuration nothing else builds — a `#[cfg(feature =
    // "serde")]` derive that stopped compiling would otherwise be found by
    // the first consumer to turn it on. One step, both configurations that
    // would otherwise rot: no `pdb`, no `rayon`, no `clap` (task DEPS moved
    // it behind the default-on `cli` feature), `serde` on.
    //
    // Wave 6 task 5 (fix round 1, L9): the same shape is then *run*, not
    // only linted — `tests/pe_anomalies_test.rs` pins the anomaly list's
    // order equal under rayon and without it, and the serde round trip of
    // every `Anomaly` variant, and both pins are only ever exercised in
    // this configuration. Until then the serial-shape pin was a claim the
    // gate never checked; now the step's line ends `&& cargo test …`.
    //
    // Task R7, fix round 1 (review M1): the same command also runs
    // `tests/function_map_test.rs`, whose `serde` legs read a function map
    // back through `FunctionMapWire` (the fingerprint and the lookup indexes
    // rebuilt from the facts, never taken from the blob) — code only this
    // shape compiles. That file needs no host image and no strict variable
    // (its fixtures are built in the test), so it runs here whole: its other
    // legs are the default shape's, a few seconds, now pinned without rayon too.
    //
    // Task DEPS, fix round 1: a second shape nothing else builds is `remu64`
    // alone. Its own `iced-x86` dependency asks only for `std`, `decoder`
    // and `instr_info`, but every other build in the gate turns iced's
    // defaults back on (rdex, remu64-tui, remu64-coverage, remu64-protocol's
    // `code_asm`, remu64's own dev-dependency), so a formatter or encoder
    // call added to `remu64/src` would pass every other step and break only
    // a consumer that depends on `remu64` by itself. `clippy -p remu64 --lib`
    // resolves remu64's features on their own (resolver 2 activates no
    // dev-dependency for a `--lib` build), so it is the command that sees it.
    // It is a second follow-up rather than a seventh step: the step already
    // proves "the shapes the workspace build hides", and the step count is
    // part of what the pass line and the docs say.
    Step {
        name: "clippy-no-pdb",
        proves: "rdex still builds and lints clean without its optional dependencies (no pdb, no rayon, no clap) and with the serde feature on, its no-rayon output pins pass, and remu64 builds and lints clean on its own minimal iced-x86 feature set",
        args: &[
            "clippy",
            "-p",
            "rdex",
            "--no-default-features",
            "--features",
            "serde",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        env: &[],
        then: &[
            &[
                "test",
                "-p",
                "rdex",
                "--no-default-features",
                "--features",
                "serde",
                "--test",
                "pe_anomalies_test",
                "--test",
                "function_map_test",
            ],
            &["clippy", "-p", "remu64", "--lib", "--", "-D", "warnings"],
        ],
    },
    Step {
        name: "test",
        proves: "the suite passes and every differential oracle actually ran",
        // **`--no-fail-fast`, so a red gate names everything that is red.**
        // Without it cargo stops after the first failing target and the
        // targets behind it never run, so one failure in `rdex` hides
        // whatever the differential oracle would have said. That is the
        // opposite of this step's own claim -- that every oracle *ran* --
        // and it costs nothing on a green tree, where every target runs
        // anyway.
        args: &["test", "--workspace", "--no-fail-fast"],
        env: ORACLE_STRICT_ENV,
        then: &[],
    },
    // Wave 6, task 0 (audit decision D6): the VectRE contract is checked by
    // a tool, not by grep. `cargo semver-checks` compares the public API of
    // each crate in [`API_PACKAGES`] with the commit [`SEMVER_BASELINE_FILE`]
    // names, and a breaking change is red — **unless every commit that moved
    // the baseline since it declares the break** with a `breaking:` line in
    // its message, the way wave 5 task 7 did for `ModuleHit`. `-p <crate>`
    // and the hash are appended at run time; see [`run_api_step`] for the
    // rule and [`api_verdict`] for its shape.
    //
    // The crates are `publish = false`, so the baseline is a commit hash in
    // a checked-in file rather than a crates.io release: a commit that
    // breaks the API moves the file in the same commit, and the diff shows
    // it. `cargo-semver-checks` is a tool the pre-flight demands by name
    // (`cargo install cargo-semver-checks --locked`); it does not skip.
    Step {
        name: "api",
        proves: "the public API of rdex and remu64 did not break against the baseline commit, or every commit that moved the baseline declared the break",
        args: &["semver-checks", "check-release"],
        env: &[],
        then: &[],
    },
];

/// The crates the `api` step holds to the baseline: the two VectRE
/// consumes (`docs/VECTRE-HANDOFF.md` §1 names `rdex`'s readers and
/// `remu64::{Engine, Register, Permission, EngineMode, Flags}` and
/// `remu64::memory::*`). `remu64-protocol` and `remu64-tui` have no
/// consumer contract; `xtask` and `remu64-coverage` are `publish = false`
/// tools.
const API_PACKAGES: &[&str] = &["rdex", "remu64"];

/// Where the `api` step's baseline commit is written: one hash, one line.
///
/// Moved forward by the commit that breaks the API (to its parent, since a
/// commit cannot name itself), and by the next commit after it to that
/// commit — the step compares against whichever it holds, and says which.
const SEMVER_BASELINE_FILE: &str = "rdex/semver-baseline.rev";

/// How much of the baseline hash is handed to `--baseline-rev`.
///
/// `cargo-semver-checks` names its baseline build directory after the rev
/// it was given — `target/semver-checks/git-<rev>/local-rdex-0_1_0-x86_64_
/// pc_windows_msvc-<hash>/target/debug/build/<crate>-<hash>/…` — and with
/// the full forty characters that path put `link.exe` past `MAX_PATH` on a
/// build script (LNK1104, measured 2026-09-19 under a 50-character
/// workspace path). Twelve hex digits are unambiguous in a repository this
/// size and thirty characters shorter.
const SEMVER_BASELINE_ABBREV: usize = 12;

/// The baseline hash [`SEMVER_BASELINE_FILE`] holds, validated as a hash
/// and abbreviated to [`SEMVER_BASELINE_ABBREV`] digits for the command
/// line.
fn read_semver_baseline(workspace: &Path) -> Result<String, String> {
    let path = workspace.join(SEMVER_BASELINE_FILE);
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("could not read {SEMVER_BASELINE_FILE}: {error}"))?;
    parse_semver_baseline(&text)
}

/// The first non-comment line of the baseline file, abbreviated for the
/// command line; see [`parse_semver_baseline_full`].
fn parse_semver_baseline(text: &str) -> Result<String, String> {
    let hash = parse_semver_baseline_full(text)?;
    Ok(hash[..SEMVER_BASELINE_ABBREV].to_string())
}

/// The first non-comment line of the baseline file, which must be a full
/// 40-digit commit hash (R11 fix round 2: `rdex/facts.recorded` records it
/// per block and compares by equality, so the two files name a commit one
/// way).
fn parse_semver_baseline_full(text: &str) -> Result<String, String> {
    let hash = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .ok_or_else(|| format!("{SEMVER_BASELINE_FILE} names no commit"))?;
    if hash.len() != 40 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{SEMVER_BASELINE_FILE} holds `{hash}`, which is not a full 40-digit git commit hash"
        ));
    }
    Ok(hash.to_string())
}

/// How the baseline file moved since the baseline commit: the fact the
/// `api` step's rule turns on when the tool reports a break.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BaselineMoved {
    /// No commit in `<baseline>..HEAD` touched the file, and the working
    /// tree matches `HEAD`.
    No,
    /// The file differs from `HEAD`: an uncommitted move, which no commit
    /// message can vouch for. Red — the gate judges commits.
    InWorkingTree,
    /// The commits in `<baseline>..HEAD` that touched the file, oldest
    /// first, each with whether its message carries a `breaking:` line.
    /// A break is declared when every one of them does.
    Committed(Vec<BaselineMove>),
}

/// One commit that moved the baseline file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BaselineMove {
    /// The full hash; [`BaselineMove::short`] is what messages print.
    commit: String,
    /// Its message carries a line starting `breaking:`.
    declared: bool,
    /// The hash the file names is the one its parent named: the commit
    /// edited the file (a comment, whitespace) without moving it. R11 fix
    /// round 2: such an edit is refused, `breaking:` line or not.
    keeps_hash: bool,
}

impl BaselineMove {
    fn short(&self) -> &str {
        &self.commit[..self.commit.len().min(SEMVER_BASELINE_ABBREV)]
    }
}

/// Ask git how the baseline file moved since `baseline`.
///
/// `git log <baseline>..HEAD -- <file>` rather than `HEAD~1..HEAD`: the
/// commit *after* a declared break is otherwise red with "did not move"
/// unless its author knows to advance the baseline, and the range is the
/// question actually being asked — "is every move since the baseline a
/// declaration?".
fn baseline_moved(workspace: &Path, baseline: &str) -> Result<BaselineMoved, String> {
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(args)
            .output()
            .map_err(|error| format!("git could not be run: {error}"))
    };
    let dirty = !git(&["diff", "--quiet", "HEAD", "--", SEMVER_BASELINE_FILE])?
        .status
        .success();
    if dirty {
        return Ok(BaselineMoved::InWorkingTree);
    }
    let range = format!("{baseline}..HEAD");
    // `--diff-filter=M`: the commit that *created* the file is not a move
    // (the baseline it wrote is the one being compared against), and
    // without the filter it would be judged as one the first time a break
    // lands after it.
    let output = git(&[
        "log",
        "--reverse",
        "--diff-filter=M",
        "--format=%H%x00%B%x01",
        &range,
        "--",
        SEMVER_BASELINE_FILE,
    ])?;
    if !output.status.success() {
        return Err(format!(
            "git log {range} -- {SEMVER_BASELINE_FILE} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut moved = parse_baseline_moves(&String::from_utf8_lossy(&output.stdout));
    if let BaselineMoved::Committed(moves) = &mut moved {
        // The hash each mover names against its parent's. `--diff-filter=M`
        // means the parent has the file. A side that does not parse is not
        // "the same hash": that is a different refusal, made where the file
        // is read.
        let hash_at = |spec: String| -> Result<Option<String>, String> {
            let shown = git(&["show", &spec])?;
            Ok(shown
                .status
                .success()
                .then(|| parse_semver_baseline_full(&String::from_utf8_lossy(&shown.stdout)).ok())
                .flatten())
        };
        for mv in moves.iter_mut() {
            let after = hash_at(format!("{}:{SEMVER_BASELINE_FILE}", mv.commit))?;
            let before = hash_at(format!("{}^:{SEMVER_BASELINE_FILE}", mv.commit))?;
            mv.keeps_hash = after.is_some() && after == before;
        }
    }
    Ok(moved)
}

/// The `%H%x00%B%x01` records of [`baseline_moved`]'s `git log`.
fn parse_baseline_moves(log: &str) -> BaselineMoved {
    let moves: Vec<BaselineMove> = log
        .split('\x01')
        .filter_map(|record| {
            let (commit, message) = record.trim_start_matches('\n').split_once('\0')?;
            Some(BaselineMove {
                commit: commit.trim().to_string(),
                declared: message_has_breaking_line(message),
                keeps_hash: false,
            })
        })
        .collect();
    if moves.is_empty() {
        BaselineMoved::No
    } else {
        BaselineMoved::Committed(moves)
    }
}

/// A commit message declares a break with a line that starts `breaking:`.
fn message_has_breaking_line(message: &str) -> bool {
    message
        .lines()
        .any(|line| line.trim_start().starts_with("breaking:"))
}

/// What `cargo semver-checks` said, read from its `Summary` line rather
/// than its exit code.
///
/// The tool exits 1 both for "semver requires new major version" and for
/// every error it cannot recover from — a baseline rev it cannot check out,
/// a rustdoc of the baseline that fails, an installed version that does not
/// know the rustdoc JSON format of the `stable` this project deliberately
/// moves. One bit cannot tell those apart, and treating a crash as a break
/// is the wrong diagnosis in the common case and a **green** in the
/// declared-break case. So the output is teed and the `Summary` line is the
/// measurement; no `Summary` is no measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SemverOutcome {
    /// `Summary no semver update required`.
    Compatible,
    /// `Summary semver requires new major version`.
    Breaking,
}

/// The `Summary` line of one `cargo semver-checks check-release` run.
fn parse_semver_summary(output: &str) -> Result<SemverOutcome, String> {
    let summary = output
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("Summary "))
        .ok_or_else(|| {
            "cargo semver-checks did not finish (no `Summary` line in its output); nothing was measured. This is a tool failure, not a verdict on the API: read its output above, and if it says the rustdoc format is unsupported, update the tool (`cargo install cargo-semver-checks --locked`)".to_string()
        })?;
    if summary.starts_with("no semver update required") {
        Ok(SemverOutcome::Compatible)
    } else if summary.starts_with("semver requires new major version") {
        Ok(SemverOutcome::Breaking)
    } else if summary.starts_with("semver requires new minor version") {
        // A minor bump is additive: not a break for a consumer.
        Ok(SemverOutcome::Compatible)
    } else {
        Err(format!(
            "cargo semver-checks printed a `Summary` this gate does not know how to read: `{summary}`; nothing was measured. Teach parse_semver_summary the new wording rather than guessing"
        ))
    }
}

/// What the `api` step compares HEAD against, decided from git before the
/// tool runs — fix round 2, R1.
///
/// The reference is the **later** of the baseline file's hash and the last
/// commit that modified the file (the last declared move). A declared break
/// at commit A moves the file to A's parent; without this, every later
/// undeclared break was checked against that parent, found the movers all
/// declared, and passed as "declared" — A shielded everything after it until
/// someone advanced the baseline, which nothing enforced.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ApiReference {
    /// Compare against the file's hash. `movers` are the declared moves in
    /// `<baseline>..HEAD`, the last of which is HEAD itself (a break found
    /// here is the one HEAD declares); empty when nothing moved (a break
    /// found here is undeclared).
    Baseline { rev: String, movers: Vec<String> },
    /// HEAD is later than the last declared move: compare against that
    /// move, so a second break after it must declare itself too.
    LastMove { rev: String },
    /// HEAD is the last declared move **and the working tree differs from
    /// it**: compare the working tree against HEAD itself. HEAD's
    /// declaration covers HEAD's break; an uncommitted change on top of it
    /// is vouched for by no message, so a break it adds is red (wave 6 task
    /// 11: the first declared break under this rule showed that, compared
    /// against the file's hash, an uncommitted break at such a HEAD passed
    /// as "declared" — `the_api_step_reds_on_breaking_changes_in_a_scratch_copy`
    /// went red at that HEAD).
    UncommittedOnDeclared { rev: String },
}

impl ApiReference {
    fn rev(&self) -> &str {
        match self {
            ApiReference::Baseline { rev, .. }
            | ApiReference::LastMove { rev }
            | ApiReference::UncommittedOnDeclared { rev } => rev,
        }
    }
}

/// [`api_reference`], then: when HEAD is the last declared move and the
/// working tree differs from HEAD, the working tree is compared against
/// HEAD ([`ApiReference::UncommittedOnDeclared`]). Pure, so every branch is
/// a unit test.
fn api_reference_for_tree(
    reference: ApiReference,
    head: &str,
    tree_differs_from_head: bool,
) -> ApiReference {
    match reference {
        ApiReference::Baseline { movers, .. } if !movers.is_empty() && tree_differs_from_head => {
            ApiReference::UncommittedOnDeclared {
                rev: head[..head.len().min(SEMVER_BASELINE_ABBREV)].to_string(),
            }
        }
        other => other,
    }
}

/// Whether any tracked file differs from HEAD (`git diff --quiet HEAD`).
fn tree_differs_from_head(workspace: &Path) -> Result<bool, String> {
    let status = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["diff", "--quiet", "HEAD"])
        .status()
        .map_err(|error| format!("git could not be run: {error}"))?;
    Ok(!status.success())
}

/// The reference, or the red that git alone decides: an uncommitted move,
/// or a mover without the line.
fn api_reference(
    baseline: &str,
    moved: &BaselineMoved,
    head: &str,
) -> Result<ApiReference, String> {
    match moved {
        BaselineMoved::InWorkingTree => Err(format!(
            "{SEMVER_BASELINE_FILE} is modified in the working tree — an uncommitted move that no commit message vouches for. Commit the move with a `breaking:` line naming what broke and that VectRE does not use it, then re-run: the gate judges commits."
        )),
        BaselineMoved::No => Ok(ApiReference::Baseline {
            rev: baseline.to_string(),
            movers: Vec::new(),
        }),
        BaselineMoved::Committed(moves) => {
            let kept: Vec<&str> = moves
                .iter()
                .filter(|m| m.keeps_hash)
                .map(BaselineMove::short)
                .collect();
            if !kept.is_empty() {
                return Err(format!(
                    "{SEMVER_BASELINE_FILE} was edited by {} without changing the hash it names; a `breaking:` line with no baseline change declares nothing, and `rdex/facts.recorded` (which records the hash per FACTS_VERSION) would not hear of it. Move the file to the parent of the breaking commit, or revert the edit.",
                    kept.join(", ")
                ));
            }
            let undeclared: Vec<&str> = moves
                .iter()
                .filter(|m| !m.declared)
                .map(BaselineMove::short)
                .collect();
            if !undeclared.is_empty() {
                return Err(format!(
                    "{SEMVER_BASELINE_FILE} moved since {baseline}, but {} of the {} commit(s) that moved it carry no `breaking:` line ({}) — a break is declared by both the file and the message, so a reviewer reading `git log` sees it without opening the diff. Amend, or restore the baseline and keep the API.",
                    undeclared.len(),
                    moves.len(),
                    undeclared.join(", ")
                ));
            }
            let last = moves.last().expect("Committed carries at least one move");
            if head.starts_with(&last.commit) || last.commit.starts_with(head) {
                Ok(ApiReference::Baseline {
                    rev: baseline.to_string(),
                    movers: moves.iter().map(|m| m.short().to_string()).collect(),
                })
            } else {
                Ok(ApiReference::LastMove {
                    rev: last.short().to_string(),
                })
            }
        }
    }
}

/// The `api` step's rule, as a pure function of what `cargo semver-checks`
/// said and what git said, so every branch is a unit test.
///
/// * Compatible with the reference: green.
/// * Breaking against the file's hash, and HEAD is the last of the declared
///   movers: green, naming them — that is the declaration.
/// * Breaking against the file's hash and nothing moved: red, naming the
///   file and the rule.
/// * Breaking against the last declared move: red — a second break after a
///   declared one, undeclared.
///
/// (An uncommitted move and an undeclared mover are red before the tool
/// runs — [`api_reference`].)
fn api_verdict(
    package: &str,
    outcome: SemverOutcome,
    reference: &ApiReference,
) -> Result<String, String> {
    match (outcome, reference) {
        (SemverOutcome::Compatible, ApiReference::Baseline { rev, .. }) => {
            Ok(format!("{package}'s public API is compatible with {rev}"))
        }
        (SemverOutcome::Compatible, ApiReference::LastMove { rev }) => Ok(format!(
            "{package}'s public API is compatible with {rev}, the last declared baseline move"
        )),
        (SemverOutcome::Breaking, ApiReference::Baseline { rev, movers }) if !movers.is_empty() => {
            Ok(format!(
                "{package}'s public API breaks against {rev}, declared: every commit that moved {SEMVER_BASELINE_FILE} since ({}) carries a `breaking:` line, and HEAD is the last of them",
                movers.join(", ")
            ))
        }
        (SemverOutcome::Breaking, ApiReference::Baseline { rev, .. }) => Err(format!(
            "{package}'s public API breaks against {rev} (cargo semver-checks lists what, above) and {SEMVER_BASELINE_FILE} did not move. A change that must break the API moves the baseline in the same commit and says `breaking: <what> — VectRE does not use it (grep on <date>)` in its message; anything else keeps the old item and adds beside it (see docs/VECTRE-HANDOFF.md section 5)."
        )),
        (SemverOutcome::Compatible, ApiReference::UncommittedOnDeclared { rev }) => Ok(format!(
            "{package}'s public API in the working tree is compatible with HEAD ({rev}), whose own break is declared"
        )),
        (SemverOutcome::Breaking, ApiReference::UncommittedOnDeclared { rev }) => Err(format!(
            "{package}'s public API in the working tree breaks against HEAD ({rev}) (cargo semver-checks lists what, above). HEAD's `breaking:` line declares HEAD's break; {SEMVER_BASELINE_FILE} did not move for this one, and no commit message vouches for an uncommitted change. Commit it with the baseline moved and a `breaking:` line, or keep the API."
        )),
        (SemverOutcome::Breaking, ApiReference::LastMove { rev }) => Err(format!(
            "{package}'s public API breaks against {rev}, the last declared baseline move (cargo semver-checks lists what, above): a second break after a declared one, undeclared. Move {SEMVER_BASELINE_FILE} again in the same commit with a `breaking:` line, or keep the API."
        )),
    }
}

/// One `cargo semver-checks check-release -p <package> --baseline-rev
/// <baseline>` in `workspace`, teed, read by its `Summary` line.
fn semver_check(
    workspace: &Path,
    cargo: &str,
    step_args: &[&str],
    package: &str,
    baseline: &str,
) -> Result<(SemverOutcome, String), String> {
    let mut args: Vec<&str> = step_args.to_vec();
    args.extend(["-p", package, "--baseline-rev", baseline]);
    eprintln!("$ cargo {}", args.join(" "));
    let mut command = Command::new(cargo);
    command.args(&args).current_dir(workspace);
    let (status, captured) = run_command_tee(&mut command)
        .map_err(|error| format!("could not launch `{cargo}`: {error}"))?;
    if let Some(what) = status.code().and_then(os_refused_to_start_it) {
        return Err(format!(
            "`cargo semver-checks` exited {:#010x}: {what}. Nothing was measured.",
            status.code().unwrap_or(1)
        ));
    }
    parse_semver_summary(&captured).map(|outcome| (outcome, captured))
}

/// `git rev-parse HEAD` in `workspace`.
fn head_commit(workspace: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|error| format!("git could not be run: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Run the `api` step over `packages`: the reference from git
/// ([`api_reference`]), each package through [`semver_check`] against it,
/// each verdict through [`api_verdict`]; the first red wins. Returns the
/// lines to print on success, and beside either the tool's captured output
/// (so a test can quote the lints).
fn api_step_over_detailed(
    workspace: &Path,
    cargo: &str,
    step_args: &[&str],
    packages: &[&str],
) -> (Result<String, String>, String) {
    let mut printed = String::new();
    let result = (|| {
        let baseline = read_semver_baseline(workspace)?;
        let moved = baseline_moved(workspace, &baseline)?;
        let head = head_commit(workspace)?;
        let reference = api_reference_for_tree(
            api_reference(&baseline, &moved, &head)?,
            &head,
            tree_differs_from_head(workspace)?,
        );
        if let ApiReference::UncommittedOnDeclared { rev } = &reference {
            eprintln!(
                "reference: HEAD {rev} — HEAD declares a break and the working tree differs from it, so the uncommitted change is checked against HEAD"
            );
        }
        if let ApiReference::LastMove { rev } = &reference {
            eprintln!(
                "reference: {rev}, the last declared move of {SEMVER_BASELINE_FILE} (later than the file's {baseline})"
            );
        }
        let mut lines = Vec::new();
        for package in packages {
            let (outcome, output) =
                semver_check(workspace, cargo, step_args, package, reference.rev())?;
            printed.push_str(&output);
            lines.push(api_verdict(package, outcome, &reference)?);
        }
        Ok(lines.join("\n"))
    })();
    (result, printed)
}

/// [`api_step_over_detailed`] without the captured output.
fn api_step_over(
    workspace: &Path,
    cargo: &str,
    step_args: &[&str],
    packages: &[&str],
) -> Result<String, String> {
    api_step_over_detailed(workspace, cargo, step_args, packages).0
}

/// The `api` step as the gate runs it: [`API_PACKAGES`] in `workspace`,
/// after [`check_facts_record`].
fn run_api_step(workspace: &Path, cargo: &str, step: &Step) -> Result<String, String> {
    let facts = check_facts_record(workspace)?;
    api_step_over(workspace, cargo, step.args, API_PACKAGES)
        .map(|lines| format!("{lines}\n{facts}"))
}

/// The history of `rdex::facts` (VectRE request R11): one block per
/// `FACTS_VERSION`, read by `rdex/tests/facts_test.rs`.
const FACTS_RECORD_FILE: &str = "rdex/facts.recorded";

/// The ref a **green** `cargo xtask gate` on `main` moves to the commit it
/// gated (R11 fix round 4): what the gate announced as `main`, and so what
/// VectRE's path dependency may have read and pinned. It moves by success,
/// not by movement — a fast-forward, a probe and a reset leave it alone —
/// and only forward ([`advance_facts_marker`]). The deliberate override is
/// `git update-ref refs/facts/published <commit>` (docs/VECTRE-HANDOFF.md
/// section 6).
const FACTS_MARKER_REF: &str = "refs/facts/published";

/// The refs whose copy of [`FACTS_RECORD_FILE`], at the merge base with
/// `HEAD`, the working tree must extend: `origin/main` is what was pushed,
/// and [`FACTS_MARKER_REF`] is what the last green gate on `main`
/// published. A block on local `main` past the marker is not yet final.
const FACTS_GUARD_REFS: &[&str] = &["origin/main", FACTS_MARKER_REF];

/// The refs the pre-flight requires one of ([`HostFacts::published_ref`]):
/// a clone with neither has no `main` a gate could ever publish from and
/// nothing pushed to compare with. A missing [`FACTS_MARKER_REF`] alone is
/// not a refusal: before the first green gate on `main` nothing was
/// published through it.
const FACTS_CLONE_REFS: &[&str] = &["origin/main", "main"];

/// Whether `tree` extends `published`: every byte of the published record,
/// in order, then anything. Line endings are compared as LF, so a checkout
/// that converts to CRLF is not a false red.
///
/// `facts_test` checks that the record, the facade and `FACTS_VERSION`
/// agree, and it cannot see a block that was edited rather than appended:
/// the edited file is self-consistent, and the number VectRE pinned now
/// means something else. That edit is only visible against a copy the
/// consumer may have read, which is git's to give, so the check lives here,
/// in the step that already runs git and never skips (task R11, fix round 1).
fn facts_record_extends(published: &str, tree: &str, reference: &str) -> Result<(), String> {
    let published = published.replace("\r\n", "\n");
    let tree = tree.replace("\r\n", "\n");
    if let Some(appended) = tree.strip_prefix(&published) {
        // A byte prefix alone would let a line be added to the *last*
        // published block (at the end of the file, so after every published
        // byte): the appended text must open a new block before it says
        // anything.
        let first = appended
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'));
        return match first {
            Some(line) if !line.starts_with("version ") => Err(format!(
                "{FACTS_RECORD_FILE} adds `{line}` to the last block published on {reference}, after its last line: a published block is closed, so a change opens a new `version` block with a new number (docs/VECTRE-HANDOFF.md section 6)."
            )),
            _ => Ok(()),
        };
    }
    let same = published
        .bytes()
        .zip(tree.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let line = published.as_bytes()[..same]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1;
    Err(format!(
        "{FACTS_RECORD_FILE} does not extend its copy on {reference}: the first difference is on line {line}. A block already on {reference} may be the FACTS_VERSION VectRE pinned, so it is never edited or removed; restore it and append a new block with a new number instead (docs/VECTRE-HANDOFF.md section 6)."
    ))
}

/// [`facts_record_extends`] against the record this branch **inherited**
/// from each of [`FACTS_GUARD_REFS`]: the file at `merge-base HEAD <ref>`,
/// not at the ref's tip (fix round 2). The tip is wrong twice: a branch cut
/// before a record was published inherited none and would be told to
/// restore blocks it never saw, and a branch behind the ref would be held
/// to blocks appended after it forked. The merge base is what the branch
/// was given, so a block it changed is a block it had.
///
/// Why a marker and not `main` (fix round 4). On `main` the merge base with
/// `main` is `HEAD`, so a `main` leg sees only uncommitted edits; and
/// `main`'s reflog confuses "main pointed here for a moment" with
/// "published": the merge cycle fast-forwards `main` to a task, resets it
/// after a red probe, and fast-forwards again to a fix on top, so a copy
/// that was never published is back in `HEAD`'s history. What was
/// published is what a green gate on `main` announced, and that is
/// [`FACTS_MARKER_REF`]: an edit committed on `main` after it is red,
/// naming the marker; a rewrite before it is green.
///
/// Each ref ends one of three ways, each named in the printed line: the
/// ref is absent (a missing marker is not a refusal: no green gate on
/// `main` has published anything yet); the ref exists and the merge base
/// holds no record (a pass: nothing was published to this branch, so there
/// is nothing to edit); the record there is extended. When neither
/// `origin/main` nor `main` exists the step is red, the same refusal the
/// pre-flight makes at `[1/6]`: that clone has nothing to compare with.
fn check_facts_record(workspace: &Path) -> Result<String, String> {
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(args)
            .output()
            .map_err(|error| format!("git could not be run: {error}"))
    };
    if !published_ref_present(workspace) {
        return Err(format!(
            "{FACTS_RECORD_FILE}: neither origin/main nor main exists in this clone, so there is no published record to hold it to and nothing was measured. Fetch or create main (`git fetch origin main:main`) and re-run."
        ));
    }
    let tree = std::fs::read_to_string(workspace.join(FACTS_RECORD_FILE)).unwrap_or_default();
    let mut compared = Vec::new();
    for reference in FACTS_GUARD_REFS {
        let resolved = git(&[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{reference}^{{commit}}"),
        ])?;
        if !resolved.status.success() {
            compared.push(format!("{reference}: ref absent"));
            continue;
        }
        let base = git(&["merge-base", "HEAD", reference])?;
        if !base.status.success() {
            // Exit 1 with nothing on stderr is git's "no common ancestor".
            let stderr = String::from_utf8_lossy(&base.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                format!(
                    "{FACTS_RECORD_FILE}: HEAD has no common ancestor with {reference}, so the record it inherited cannot be found: a shallow clone? `git fetch --unshallow`, then re-run."
                )
            } else {
                format!("git merge-base HEAD {reference} failed: {stderr}")
            });
        }
        let base = String::from_utf8_lossy(&base.stdout).trim().to_string();
        let short = &base[..base.len().min(SEMVER_BASELINE_ABBREV)];
        let spec = format!("{base}:{FACTS_RECORD_FILE}");
        if !git(&["cat-file", "-e", &spec])?.status.success() {
            compared.push(format!("{reference}: no record at the merge base {short}"));
            continue;
        }
        let shown = git(&["show", &spec])?;
        if !shown.status.success() {
            return Err(format!(
                "git show {spec} failed: {}",
                String::from_utf8_lossy(&shown.stderr).trim()
            ));
        }
        let at = if *reference == FACTS_MARKER_REF {
            format!(
                "{reference} (the merge base {short}; the marker a green gate on main moves to what it published)"
            )
        } else {
            format!("{reference} (the merge base {short})")
        };
        facts_record_extends(&String::from_utf8_lossy(&shown.stdout), &tree, &at)?;
        compared.push(format!("{reference}: extended (merge base {short})"));
    }
    Ok(format!("{FACTS_RECORD_FILE}: {}", compared.join(", ")))
}

/// What a green `cargo xtask gate` does last (R11 fix round 4): move
/// [`FACTS_MARKER_REF`] to the commit it gated, **forward only**, and only
/// when that commit is what `main` is. Called from exactly one place, the
/// arm of `run_gate` that has just proved every step passed and the tree
/// unchanged across the run; a red gate, or one whose tree moved, never
/// reaches it.
///
/// `head_at_start` is `HEAD` as the gate read it before the first step.
/// The marker is left where it is, with the reason as the returned line,
/// when: `HEAD` is not `refs/heads/main` (a task branch's green gate
/// publishes nothing); `HEAD` is not the commit read at the start; a
/// tracked file differs from `HEAD` (the gate measured the working tree,
/// so it did not measure that commit); or the marker is not an ancestor of
/// `HEAD` (`main` was rewritten behind it: moving it back or sideways is
/// the deliberate `git update-ref refs/facts/published <commit>`, never
/// the gate's). `Err` only when git itself fails: a green run whose
/// publication was not recorded must not look like one that was.
fn advance_facts_marker(
    workspace: &Path,
    head_at_start: Option<&str>,
) -> Result<MarkerOutcome, String> {
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(args)
            .output()
            .map_err(|error| format!("git could not be run: {error}"))
    };
    let text =
        |output: &std::process::Output| String::from_utf8_lossy(&output.stdout).trim().to_string();
    let not_moved = |brief: String, why: String| {
        Ok(MarkerOutcome {
            line: format!("{FACTS_MARKER_REF}: not moved, {why}"),
            brief: format!("facts marker not moved: {brief}"),
        })
    };
    let short = |commit: &str| commit[..commit.len().min(12)].to_string();

    let branch = git(&["symbolic-ref", "-q", "HEAD"])?;
    let branch = if branch.status.success() {
        text(&branch)
    } else {
        "a detached HEAD".to_string()
    };
    if branch != "refs/heads/main" {
        return not_moved(
            format!("HEAD is {branch}, not main"),
            format!("HEAD is {branch}, not refs/heads/main: only a green gate on main publishes"),
        );
    }
    let head = git(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    if !head.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&head.stderr).trim()
        ));
    }
    let head = text(&head);
    match head_at_start {
        Some(start) if start == head => {}
        Some(start) => {
            return not_moved(
                "HEAD moved during the run".to_string(),
                format!(
                    "HEAD moved during the run ({start} at the start, {head} now), so the commit now on main is not the one gated"
                ),
            );
        }
        None => {
            return not_moved(
                "HEAD was not read before the first step".to_string(),
                "HEAD could not be read before the first step, so which commit was gated is unknown".to_string(),
            );
        }
    }
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"])?;
    if !dirty.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&dirty.stderr).trim()
        ));
    }
    if !text(&dirty).is_empty() {
        return not_moved(
            "tracked files differ from HEAD".to_string(),
            format!(
                "tracked files differ from {head}: the gate measured the working tree, not that commit. Commit, re-run the gate"
            ),
        );
    }
    let marker = git(&[
        "rev-parse",
        "--verify",
        "--quiet",
        &format!("{FACTS_MARKER_REF}^{{commit}}"),
    ])?;
    let old = if marker.status.success() {
        let old = text(&marker);
        if old == head {
            return Ok(MarkerOutcome {
                line: format!("{FACTS_MARKER_REF}: already at {head}"),
                brief: format!("facts marker already at {}", short(&head)),
            });
        }
        let forward = git(&["merge-base", "--is-ancestor", &old, &head])?;
        match forward.status.code() {
            Some(0) => {}
            Some(1) => {
                // The stranded marker: main was reset or rewritten behind it.
                // Named in the pass line itself, not only on a line above it.
                return not_moved(
                    format!(
                        "stranded at {}, not an ancestor of HEAD (`git update-ref {FACTS_MARKER_REF} <commit>`)",
                        short(&old)
                    ),
                    format!(
                        "it is at {old}, which is not an ancestor of {head}: it only moves forward. If main was rewritten on purpose, move it deliberately: `git update-ref {FACTS_MARKER_REF} <commit>`"
                    ),
                );
            }
            _ => {
                return Err(format!(
                    "git merge-base --is-ancestor {old} {head} failed: {}",
                    String::from_utf8_lossy(&forward.stderr).trim()
                ));
            }
        }
        old
    } else {
        // All zeros as the old value: update only if the ref does not exist.
        "0".repeat(head.len())
    };
    let updated = git(&[
        "update-ref",
        "-m",
        "xtask gate: green on main",
        FACTS_MARKER_REF,
        &head,
        &old,
    ])?;
    if !updated.status.success() {
        return Err(format!(
            "git update-ref {FACTS_MARKER_REF} {head} failed: {}",
            String::from_utf8_lossy(&updated.stderr).trim()
        ));
    }
    Ok(if old.bytes().all(|b| b == b'0') {
        MarkerOutcome {
            line: format!(
                "{FACTS_MARKER_REF}: created at {head} (published by this green gate on main)"
            ),
            brief: format!("facts marker created at {}", short(&head)),
        }
    } else {
        MarkerOutcome {
            line: format!(
                "{FACTS_MARKER_REF}: moved {old} -> {head} (published by this green gate on main)"
            ),
            brief: format!("facts marker moved to {}", short(&head)),
        }
    })
}

/// What [`advance_facts_marker`] did (R11 fix round 5): `line`, the full
/// account printed above the pass line, and `brief`, the clause the pass
/// line itself ends with, so a marker left behind (stranded by a reset of
/// `main`, or not moved for any other reason) shows in the one line people
/// read rather than only on the line above it.
#[derive(Debug)]
struct MarkerOutcome {
    line: String,
    brief: String,
}

/// The gate's pass line when every step passed and the tree is unchanged
/// across the run, ending with what the facts marker did.
fn gate_pass_line(
    total: usize,
    elapsed: f64,
    hash: u64,
    counted: &str,
    marker: &MarkerOutcome,
) -> String {
    format!(
        "gate: all {total} steps passed in {elapsed:.1}s (tree {hash:016x}, {counted}, unchanged across the run), {}",
        marker.brief
    )
}

/// How `coverage` invokes the measurement binary.
///
/// Pure data for the same reason `GATE` is: what this task actually does is
/// decided here and asserted on below, rather than assembled inline where the
/// only way to check it is to run a multi-minute sweep and read the banner.
///
/// `--release` is not an optimisation preference. The default sample decodes
/// ~100M instructions; optimised that is seconds, unoptimised it is long enough
/// that people stop re-taking the number — which is the scratchpad situation
/// this command was written to end.
const COVERAGE: &[&str] = &["run", "--release", "-p", "remu64-coverage", "--"];

/// The `cargo` invocation behind `cargo xtask funcpeval` — wave 6 task T11c.
///
/// `--release` for the same reason `coverage` uses it: the measurement builds
/// a function map over a 187 MB `chrome.dll`, twice per architecture, and a
/// debug build of that is minutes rather than seconds of nothing but the
/// reader.
const FUNCPEVAL: &[&str] = &[
    "run",
    "--release",
    "-p",
    "rdex",
    "--example",
    "funcpeval",
    "--",
];

/// The full `cargo` argument list for `funcpeval`, with the caller's arguments
/// forwarded verbatim after `--`.
fn funcpeval_args(forwarded: &[String]) -> Vec<String> {
    let mut args: Vec<String> = FUNCPEVAL.iter().map(|s| s.to_string()).collect();
    args.extend(forwarded.iter().cloned());
    args
}

/// The full `cargo` argument list for `coverage`, with the caller's arguments
/// forwarded verbatim after `--`.
fn coverage_args(forwarded: &[String]) -> Vec<String> {
    let mut args: Vec<String> = COVERAGE.iter().map(|s| s.to_string()).collect();
    args.extend(forwarded.iter().cloned());
    args
}

// ---------------------------------------------------------------------------
// `cargo xtask mutants` — the machine behind rule 4
// ---------------------------------------------------------------------------
//
// This project's fourth rule is that the dangerous defect is a test that
// *cannot fail* — MPSADBW's roster ran exactly the two `imm8` values on which
// the bug was invisible, and an assertion of `contains("x86")` was satisfied by
// the message's own trailing "x86-64 only". A surviving mutant is the
// mechanical definition of that: source changed, suite still green.
//
// The reason this is a command with a checked-in record and not a note in a
// wiki is that a *count* is a diary. "136 survivors over the Stage 2 surface"
// ages into a number nobody re-takes. What makes it a gate is the recorded
// **identity** of each survivor: a run whose survivor set is a subset of the
// record passes, and a run that produces a survivor the record does not name
// fails, naming it. So a change that quietly blinds an existing test is caught,
// while the known-and-argued survivors do not cry wolf on every run.
//
// It is deliberately *not* a `GATE` step — see `mutants_is_not_a_gate_step`.

/// One file in the mutation scope, and the reason it is worth the wall clock.
///
/// A scope with no reasons written next to it is a habit rather than a
/// decision, and habits are what this file exists to replace.
struct MutantsTarget {
    /// Path from the workspace root, forward slashes, exactly as the record
    /// spells it and as `cargo mutants --file` takes it.
    path: &'static str,
    /// Short name: what the user types to run one file, and the directory the
    /// run's output lands in under `target/mutants/`.
    slug: &'static str,
    /// Why this file is in the scope.
    because: &'static str,
}

/// The scope of the mutation run, in the order it runs.
///
/// Small on purpose. One mutant costs a full rebuild of `remu64` plus its whole
/// test suite, so the scope is a list of files somebody argued for, not a
/// wildcard. Growing it is a deliberate edit with a reason attached, and the
/// record below has to grow a block or a `not-measured:` line with it.
const MUTANTS_SCOPE: &[MutantsTarget] = &[
    MutantsTarget {
        path: "remu64/src/engine/evex.rs",
        slug: "evex",
        because: "the P1.6 guard, and the highest-value file in the workspace for this: \
                  it is a default-deny decision, so a mutation that makes it admit \
                  something without a test noticing puts the engine back to running EVEX \
                  encodings on VEX handlers — the exact bug P1.6 was written to remove",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/packed_misc.rs",
        slug: "packed_misc",
        because: "carries the PSLLDQ/PSRLDQ shared helper, whose byte-shift edge cases \
                  are precisely the shape that a roster of two convenient immediates \
                  fails to see",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/data_transfer.rs",
        slug: "data_transfer",
        because: "carries the VMOVD/VMOVQ handler, whose whole correctness is one \
                  accessor choice and one zero-extension width",
    },
    MutantsTarget {
        path: "remu64/src/cpu.rs",
        slug: "cpu",
        because: "holds `try_write_xmm` and `try_write_xmm_legacy`, the pair that is one \
                  identifier apart and decides whether bits 255:128 are zeroed or \
                  preserved for *every* vector instruction at once. \
                  tests/differential/legacy_sse_wide.rs exists because that distinction \
                  was got wrong across ~135 call sites and nothing noticed; a mutation \
                  inside the accessors themselves is the same bug one level lower, where \
                  no per-instruction case can see it",
    },
    MutantsTarget {
        path: "remu64/src/memory.rs",
        slug: "memory",
        because: "the workspace's other default-deny decision, and evex.rs is in this \
                  scope precisely because default-deny decisions fail *open* and \
                  silently: a mutated permission check or region split admits an access \
                  that should have faulted, and every test that was not asking about \
                  permissions still passes",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/arithmetic.rs",
        slug: "arithmetic",
        because: "the first file here chosen by a measurement rather than by size. Task \
                  94 gave the integer rosters their first reach tally, and on its first \
                  honest run `alu_forms` reported that 92 of its 137 rows had never once \
                  produced a zero result — so this is the roster that was *just* shown \
                  to be running on a narrower slice of the input space than anyone \
                  believed. It also sits over the family that supplied this project's \
                  founding blind spot: the ADC carry-out that lived through a whole \
                  green suite because nothing ever made the carry-out differ. A roster \
                  with a fresh blind spot, over the family with the canonical one, is \
                  where a mutation of the engine is most likely to survive",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/bitwise.rs",
        slug: "bitwise",
        because: "the second file chosen by a measurement, and chosen the same way \
                  arithmetic.rs was: instrument the roster, then mutate the engine under \
                  it. Task 98 gave the shift and bit-manipulation rosters their first \
                  reach tally — 52 rows and 146 class claims over the *operand that \
                  selects the behaviour*, a shift count of zero, a count at and past the \
                  operand width, the double-shift directions, the BMI control extremes — \
                  so this is the roster whose blind spots have just been enumerated, and \
                  this file is the engine underneath it. It is also the file where the \
                  suite is structurally least able to see a wrong answer: every shift and \
                  rotate here computes flags the architecture leaves *undefined* — OF at \
                  any count but one, AF after a logical, CF past the operand width — and \
                  an oracle that correctly refuses to compare an undefined flag cannot \
                  notice a mutation in how that flag is computed. Four of its rules \
                  (BLSMSK's CF and ZF, BLSR's CF, BZHI's CF) were written inverted here \
                  and asserted inverted beside them until the differential oracle put the \
                  question to silicon, which is this file's own evidence that its \
                  hand-written tests have agreed with it rather than checked it",
    },
    MutantsTarget {
        path: "remu64/src/engine/instructions/control_flow.rs",
        slug: "control_flow",
        because: "the first file here chosen by a generated signal rather than by a \
                  person — task 110 attributed the census's own gap list to handler \
                  files and 46 of the 74 CODE32 residue rows landed in this one — but \
                  it stays in the scope for what the sweep then found, which was not \
                  that. This is the file where an instruction's *width* is a value \
                  computed from its opcode: three helpers at its head turn a `Code` \
                  variant into 2, 4 or 8, and all three end in a defensive wildcard \
                  equal to the widest arm, so in all three the widest arm is shadowed \
                  and cannot be observed by any test whatever. Three of its eight \
                  survivors are exactly that, and a fourth width added tomorrow would \
                  be unobservable the same way, which makes this the file that teaches \
                  the idiom. It is also the only one in the engine that can make the \
                  suite *hang* rather than fail — five of its 85 mutants are \
                  non-terminating LOOP forms, the same 5.9 % memory.rs has — so a \
                  re-run of it costs 900 s a mutant where other files cost 400, and a \
                  controller sizing one has to know that before starting. And the gap \
                  it really hid is the shape a hand-written roster produces by \
                  construction: `execute_port_io` has six operand-width arms and had \
                  five tests, so a 16-bit OUT had quietly stopped being routable to a \
                  device hook while every other port form still passed",
    },
];

/// The fixed part of the `cargo mutants` invocation, with the argument for
/// every flag that is not obvious.
///
/// Pure data for the same reason `GATE` and `COVERAGE` are: what the run
/// actually did is the thing the record is a record *of*, so it is asserted on
/// below rather than assembled inline where checking it costs an hour.
const MUTANTS: &[&str] = &[
    "mutants",
    // What may be copied into each parallel build directory, and the answer is
    // "whatever this repository tracks".
    //
    // This was `--copy-target=false` until 2026-09-07, which excludes the
    // workspace's own `target/` **and nothing else**. This repository keeps
    // agent git worktrees under `.claude/`, each with a full build directory of
    // its own, and those are not the workspace's `target/`: measured, a sweep
    // spent **380 s copying `.claude/worktrees/**/target/sweep/incremental/`**
    // before dying on a file that moved under it.
    //
    // `--gitignore=true` is the broader rule and **subsumes the old flag** —
    // `/target` is itself the first line of `.gitignore` — which is why
    // cargo-mutants refuses the two together. Stating the rule as "copy what is
    // tracked" also means the next ignored directory somebody adds is excluded
    // by construction, instead of needing a second list kept in step with the
    // first. The record depends on this, so it is written out rather than left
    // to a default.
    "--gitignore=true",
    // Only the mutated package's tests. Every file in the scope is `remu64`'s,
    // and `remu64`'s own suite — the differential oracle included — is what
    // covers them; rdex's and the TUI's would add minutes per mutant to prove
    // nothing about the mutation. This is cargo-mutants' default; it is written
    // out because the record depends on it.
    "--test-workspace=false",
    // A mutation can turn a bounded loop into an unbounded one. The unmutated
    // suite takes about four minutes, and up to four of these run at once, so
    // this is a ceiling well above the honest worst case rather than a target.
    // A mutant that hits it is reported as a timeout, which is its own outcome
    // and is *not* "caught".
    "--timeout",
    "900",
    // Four build directories, each a full unoptimised build of remu64 and its
    // ~120 test binaries.
    //
    // **Four is the top of the curve, not a compromise** — measured 2026-09-13,
    // not argued. One fixed 16-mutant shard of `arithmetic.rs`
    // (`--sharding round-robin --shard 3/14`) run at `-j 1`, `4` and `8`; every
    // run produced the same 16 verdicts and no timeout anywhere. Paired on the
    // 12 mutants that were warm in all three runs, the mean per-mutant
    // build+test cost and the throughput `j / D` it implies:
    //
    //     -j 1    179 s    1.00x
    //     -j 4    354 s    2.03x
    //     -j 8    788 s    1.82x
    //
    // Eight jobs are **10% slower than four**, because four inflate each mutant
    // 1.97x and eight inflate it 4.39x — worse than linear. Raising this number
    // does not trade correctness for speed; it loses both.
    //
    // The number was right and the reason given for it was not, so the reason
    // is replaced. It used to say more jobs would "contend for the same disk".
    // They do contend — at `-j 8` the `D:` queue goes from 2.1 to 5.1 while
    // write bandwidth stays at 38-40 MB/s, which is what a saturated device
    // looks like — but **the disk is not what caps the throughput**. Moving all
    // four build directories to this host's idle NVMe drops the disk queue to
    // 0.02 and lifts write bandwidth 42%, and buys **3.5%** of wall clock,
    // because the CPU immediately takes over at 97%.
    //
    // What actually caps it is that **one job is not one core**. `cargo test`
    // builds with `num_cpus` codegen jobs and runs each test binary with
    // `num_cpus` harness threads, so a single `-j 1` job already holds 63.6% of
    // this 8-core/16-thread host; four reach 88%. There is no room for eight.
    // That is a fact about the core count, so on a host with materially more
    // cores this is the number to re-measure rather than inherit — the recipe
    // is a 16-mutant shard at two values of `-j`, about an hour.
    //
    // Two secondary costs of raising it, both measured. Each build directory
    // settles at 4.6-5.5 GB, so `-j 8` holds 37-42 GB against `-j 4`'s ~22 GB,
    // and this host has ~63 GB free when a sweep starts. And the longest single
    // build phase went from 373 s at `-j 4` to **893 s** at `-j 8`, against the
    // 900 passed above — whose own `--help` text calls it the maximum for "all
    // cargo commands". It did not trip, so this cannot prove the flag gates a
    // build phase; 7 s of margin is not a margin either way.
    "-j",
    "4",
    // The workspace `Cargo.toml`'s `[profile.sweep]`, and the reason the
    // sweep is affordable at all: `dev` builds remu64 *and its 109 integration
    // test binaries* at `opt-level = 3`, which costs 300-412 s of rebuild per
    // mutant to save 105 s of suite runtime. A mutant builds once and runs the
    // suite once, so that trade runs the wrong way here: measured on a 16-core
    // Windows host, one changed line, `dev` is 307 s build + 113 s test = 420 s
    // and this profile is 41 s + 211 s = 252 s. The full table, and the two
    // levers that turned out *not* to help, are in the profile's own comment.
    //
    // It is part of what the record is a record of: a mutant scored under a
    // different profile was scored by a different build of the same suite. The
    // profile deliberately keeps `overflow-checks` and `debug-assertions` on
    // for exactly that reason.
    "--profile",
    "sweep",
];

/// The full `cargo` argument list for one file's run.
/// Why a run that generated no mutants must be refused rather than reported.
///
/// [`runs_that_never_happened`] cannot see this one, and the reason is worth
/// stating: it looks for per-mutant logs showing a mutant the compiler never ran
/// on, so an **empty** log directory is zero such mutants and reads as clean.
///
/// Measured 2026-09-07. A sweep of `memory.rs` died during its tree copy, left
/// an empty log directory, and this command printed
/// `generated=0 caught=0 missed=0 unviable=0 timeout=0` followed by a
/// paste-ready block. The record's parser would have accepted that block: its
/// counts sum to `generated`, and naming no survivor satisfies `missed=0`.
/// `memory.rs` would then have read as measured, with nothing behind it.
fn a_run_that_generated_nothing(path: &str, generated: usize, dir: &Path) -> Option<String> {
    if generated != 0 {
        return None;
    }
    Some(format!(
        "{path}: cargo mutants generated 0 mutants, so this run measured NOTHING. It is \
         not a clean result and there is no block to paste — the counts sum correctly \
         only because they are all zero. Look at the run's own output for why it ended \
         early; a failed tree copy and a full disk both look exactly like this. Output \
         directory: {}",
        dir.display()
    ))
}

fn mutants_args(path: &str, out_dir: &Path) -> Vec<String> {
    let mut args: Vec<String> = MUTANTS.iter().map(|s| (*s).to_string()).collect();
    args.push("--file".to_string());
    args.push(path.to_string());
    args.push("--output".to_string());
    args.push(out_dir.display().to_string());
    args
}

/// Where the record lives, from the workspace root.
///
/// Beside `isa_surface.expected`, following that file's precedent: a measured
/// fact is checked in next to the thing it measures.
const RECORD_PATH: &str = "remu64/tests/mutants.recorded";

/// The workspace root, derived from this crate's manifest directory.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask/ always has a parent, which is the workspace root")
        .to_path_buf()
}

/// [`RECORD_PATH`] resolved against the workspace root, one component at a
/// time so the result is spelled with the platform's separator throughout
/// rather than half one and half the other.
fn record_path() -> PathBuf {
    RECORD_PATH
        .split('/')
        .fold(workspace_root(), |path, part| path.join(part))
}

/// How one file's mutants came out.
///
/// The four outcomes are kept apart on purpose. **A compile error is not a
/// caught mutant**: `unviable` means the mutated tree did not build, which says
/// nothing at all about whether a test would have noticed the change. Folding
/// it into `caught` — which is what a single "killed" number does — inflates the
/// score with mutants no test ever ran against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    generated: usize,
    caught: usize,
    missed: usize,
    unviable: usize,
    timeout: usize,
}

impl Counts {
    /// `generated` must be the other four summed. Enforced when a record is
    /// parsed, so a record cannot quietly lose a category.
    fn adds_up(&self) -> bool {
        self.generated == self.caught + self.missed + self.unviable + self.timeout
    }

    fn render(&self) -> String {
        format!(
            "generated={} caught={} missed={} unviable={} timeout={}",
            self.generated, self.caught, self.missed, self.unviable, self.timeout
        )
    }
}

/// A survivor in the record: the mutant, and the argument for it being there.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedSurvivor {
    /// The line `cargo mutants` prints, verbatim: `file:line:col: mutation`.
    mutant: String,
    /// Either "this is a real gap, and here is the test that should exist" or
    /// "this mutation is unobservable, and here is why". The parser refuses a
    /// survivor without one, because an unexplained survivor in the record is
    /// this whole command's failure mode one level up.
    reason: String,
}

/// One measured file's block in the record.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedFile {
    path: String,
    measured: String,
    counts: Counts,
    survivors: Vec<RecordedSurvivor>,
}

/// A file in the scope that has deliberately *not* been measured, and why.
///
/// The point of carrying these is honesty about coverage: a record that names
/// what it has not covered can be trusted about what it has.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NotMeasured {
    path: String,
    why: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Record {
    files: Vec<RecordedFile>,
    not_measured: Vec<NotMeasured>,
}

impl Record {
    fn file(&self, path: &str) -> Option<&RecordedFile> {
        self.files.iter().find(|f| f.path == path)
    }

    fn is_not_measured(&self, path: &str) -> bool {
        self.not_measured.iter().any(|n| n.path == path)
    }
}

/// Put a mutant line into the one spelling the record and the run both use.
///
/// `cargo mutants` prints the path with the platform's separator, so the same
/// mutant is `remu64\src\...` on Windows and `remu64/src/...` in the checked-in
/// record. Only the path is rewritten — the mutation text after the first
/// `": "` is left exactly as printed, because a backslash there would belong to
/// the mutated expression and not to a directory.
fn normalize_mutant(line: &str) -> String {
    let line = line.trim();
    match line.find(": ") {
        Some(cut) => format!("{}{}", line[..cut].replace('\\', "/"), &line[cut..]),
        None => line.replace('\\', "/"),
    }
}

/// Parse the checked-in record.
///
/// Strict by design. Every rejection below is a way the record could otherwise
/// come to say something it has not measured:
///
/// * a `survivor:` with no `reason:` — the unexplained survivor;
/// * `counts:` whose parts do not sum to `generated` — a lost category, which
///   is how `unviable` gets quietly counted as `caught`;
/// * a block naming fewer survivors than its own `missed:` count — a record
///   that claims a gate it does not hold;
/// * an unknown key — a typo that would otherwise be silently ignored, taking
///   whatever it was carrying with it.
fn parse_record(text: &str) -> Result<Record, String> {
    let mut record = Record::default();
    let mut block: Option<(RecordedFile, bool, bool)> = None;
    let mut pending: Option<String> = None;

    // A survivor is only recorded once its reason has been read; this closes
    // the one that is open, and refuses if there is nothing to close it with.
    fn close_pending(pending: &mut Option<String>, line_no: usize) -> Result<(), String> {
        match pending.take() {
            None => Ok(()),
            Some(mutant) => Err(format!(
                "line {line_no}: the survivor `{mutant}` has no `reason:` line. Every \
                 recorded survivor must say either why it is a real gap and what test \
                 should exist, or why the mutation is unobservable."
            )),
        }
    }

    fn close_block(
        record: &mut Record,
        block: &mut Option<(RecordedFile, bool, bool)>,
    ) -> Result<(), String> {
        let Some((file, has_measured, has_counts)) = block.take() else {
            return Ok(());
        };
        if !has_measured {
            return Err(format!("`file: {}` has no `measured:` line", file.path));
        }
        if !has_counts {
            return Err(format!("`file: {}` has no `counts:` line", file.path));
        }
        if file.survivors.len() != file.counts.missed {
            return Err(format!(
                "`file: {}` records missed={} but names {} survivor(s). The identities \
                 are what makes this a gate; a count without them is a diary.",
                file.path,
                file.counts.missed,
                file.survivors.len()
            ));
        }
        record.files.push(file);
        Ok(())
    }

    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = match line.split_once(':') {
            Some((key, value)) => (key.trim(), value.trim()),
            None => return Err(format!("line {line_no}: no `key: value` on `{line}`")),
        };
        match key {
            "file" => {
                close_pending(&mut pending, line_no)?;
                close_block(&mut record, &mut block)?;
                if record.files.iter().any(|f| f.path == value) {
                    return Err(format!("line {line_no}: `{value}` is recorded twice"));
                }
                block = Some((
                    RecordedFile {
                        path: value.to_string(),
                        measured: String::new(),
                        counts: Counts::default(),
                        survivors: Vec::new(),
                    },
                    false,
                    false,
                ));
            }
            "measured" => {
                let Some((file, has_measured, _)) = block.as_mut() else {
                    return Err(format!("line {line_no}: `measured:` before any `file:`"));
                };
                if *has_measured {
                    return Err(format!(
                        "line {line_no}: a second `measured:` for `{}`",
                        file.path
                    ));
                }
                if value.is_empty() {
                    return Err(format!("line {line_no}: `measured:` is empty"));
                }
                file.measured = value.to_string();
                *has_measured = true;
            }
            "counts" => {
                let Some((file, _, has_counts)) = block.as_mut() else {
                    return Err(format!("line {line_no}: `counts:` before any `file:`"));
                };
                if *has_counts {
                    return Err(format!(
                        "line {line_no}: a second `counts:` for `{}`",
                        file.path
                    ));
                }
                file.counts =
                    parse_counts(value).map_err(|why| format!("line {line_no}: {why}"))?;
                *has_counts = true;
            }
            "survivor" => {
                close_pending(&mut pending, line_no)?;
                let Some((file, _, _)) = block.as_mut() else {
                    return Err(format!("line {line_no}: `survivor:` before any `file:`"));
                };
                let mutant = normalize_mutant(value);
                if mutant.is_empty() {
                    return Err(format!("line {line_no}: `survivor:` is empty"));
                }
                if file.survivors.iter().any(|s| s.mutant == mutant) {
                    return Err(format!("line {line_no}: `{mutant}` is recorded twice"));
                }
                pending = Some(mutant);
            }
            "reason" => {
                let Some(mutant) = pending.take() else {
                    return Err(format!(
                        "line {line_no}: `reason:` with no `survivor:` above it"
                    ));
                };
                if value.is_empty() {
                    return Err(format!("line {line_no}: `reason:` for `{mutant}` is empty"));
                }
                let (file, _, _) = block
                    .as_mut()
                    .expect("a pending survivor implies an open block");
                file.survivors.push(RecordedSurvivor {
                    mutant,
                    reason: value.to_string(),
                });
            }
            "not-measured" => {
                close_pending(&mut pending, line_no)?;
                close_block(&mut record, &mut block)?;
                let Some((path, why)) = value.split_once("--") else {
                    return Err(format!(
                        "line {line_no}: `not-measured:` needs `<path> -- <why it was not \
                         measured>`; a file left out without a reason is exactly the \
                         silence this record exists to break"
                    ));
                };
                let (path, why) = (path.trim(), why.trim());
                if path.is_empty() || why.is_empty() {
                    return Err(format!(
                        "line {line_no}: `not-measured:` needs both a path and a reason"
                    ));
                }
                record.not_measured.push(NotMeasured {
                    path: path.to_string(),
                    why: why.to_string(),
                });
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown key `{other}`. Known keys: file, measured, \
                     counts, survivor, reason, not-measured."
                ));
            }
        }
    }

    close_pending(&mut pending, text.lines().count())?;
    close_block(&mut record, &mut block)?;
    Ok(record)
}

/// `generated=28 caught=27 missed=1 unviable=0 timeout=0`, in any order, all
/// five required, and they must add up.
fn parse_counts(value: &str) -> Result<Counts, String> {
    let mut counts = Counts::default();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for field in value.split_whitespace() {
        let Some((name, number)) = field.split_once('=') else {
            return Err(format!("`{field}` is not `name=number`"));
        };
        let number: usize = number
            .parse()
            .map_err(|_| format!("`{number}` in `{field}` is not a number"))?;
        if !seen.insert(name) {
            return Err(format!("`{name}` given twice"));
        }
        match name {
            "generated" => counts.generated = number,
            "caught" => counts.caught = number,
            "missed" => counts.missed = number,
            "unviable" => counts.unviable = number,
            "timeout" => counts.timeout = number,
            other => return Err(format!("unknown count `{other}`")),
        }
    }
    for required in ["generated", "caught", "missed", "unviable", "timeout"] {
        if !seen.contains(required) {
            return Err(format!("`counts:` is missing `{required}`"));
        }
    }
    if !counts.adds_up() {
        return Err(format!(
            "generated={} but caught+missed+unviable+timeout={}. An unviable mutant did \
             not build, so no test ran against it; it is not caught, and it must not \
             vanish either.",
            counts.generated,
            counts.caught + counts.missed + counts.unviable + counts.timeout
        ));
    }
    Ok(counts)
}

/// What `--recheck` should do with one addressed file, decided from its path,
/// the parsed record and the flag alone — no filesystem, no subprocess — so
/// the decision can be unit-tested directly rather than only through the
/// multi-hour command it gates.
///
/// The bug this exists to prevent: `--recheck` skips *running* `cargo mutants`
/// and goes straight to reading an outcome directory. For a file the record
/// records `not-measured:`, that directory was never populated, so the read is
/// a `could not read ... (os error 3)` reported as a record mismatch against a
/// record that is entirely correct. The friendlier "this file is recorded
/// not-measured" message lives *after* that read, so it never gets reached.
/// Deciding before the read, from data the parsed record already carries, is
/// what makes the skip reachable.
///
/// **The subject of that sentence changed on 2026-09-13, and the old one was
/// the defect.** It used to read "with no file argument, `selected` defaults to
/// the whole [`MUTANTS_SCOPE`], which includes files recorded `not-measured:`
/// on purpose" — but a scope entry *cannot* be recorded `not-measured:`:
/// `every_file_in_the_scope_is_actually_measured` fails if one ever is, and a
/// file joins the scope with its sweep rather than before it. So the condition
/// this arm tests was false for every input the command could construct, its
/// test iterated the scope and never entered its own loop body, and the two
/// checks guaranteed each other's silence — this project's fourth rule, in its
/// own toolchain. The arm is reachable now because [`address`] resolves a name
/// against the record's `not-measured:` queue as well as against the scope, so
/// `cargo xtask mutants --recheck engine.rs` is a question somebody can ask and
/// this is the answer to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecheckDecision {
    /// Run the normal path: launch `cargo mutants` (unless `--recheck`), then
    /// read and compare its outcome directory.
    Proceed,
    /// `--recheck` was asked for a file the record says was never measured.
    /// There is no outcome directory to compare in good faith — the record
    /// already says so — so this is a skip, not a mismatch.
    SkipNotMeasured,
}

/// The pure decision behind the fix above: given one file's path, the parsed
/// record, and whether `--recheck` was asked, what should happen to it.
///
/// It takes the path rather than a [`MutantsTarget`] because the files this
/// arm is *for* are the ones with no `MutantsTarget` — the 32 the record holds
/// in its `not-measured:` queue.
///
/// Only `--recheck` triggers the skip. A full run (no `--recheck`) naming a
/// `not-measured:` file by slug is the deliberate way to *start* measuring
/// it, and must still run the campaign.
fn recheck_decision(path: &str, record: &Record, recheck: bool) -> RecheckDecision {
    if recheck && record.is_not_measured(path) {
        RecheckDecision::SkipNotMeasured
    } else {
        RecheckDecision::Proceed
    }
}

/// One file this command can address on the command line.
///
/// Two kinds, and what separates them is which document argues for the file: a
/// scope entry carries the `because:` whoever added it to [`MUTANTS_SCOPE`]
/// wrote, and a queued file carries the `not-measured:` reason the record
/// already holds. Both are arguments; only one of them has been acted on.
///
/// Before 2026-09-13 only the first kind existed, and `cargo xtask mutants`
/// answered every other name with "is not in the mutation scope" plus a list of
/// the files in it. That was right while the record described only those. It
/// stopped being right when task 110 made the record tree-relative: the record
/// now has an argued, ordered opinion about all 39 files in `remu64/src`, and a
/// command that can only speak about the swept handful cannot deliver it. Asking
/// `--recheck engine.rs` and being told the file does not exist — when the
/// record has a paragraph about why it has not been swept and what it would
/// cost — is the record's own knowledge held behind the command's vocabulary.
enum Addressed {
    /// A file in [`MUTANTS_SCOPE`]: swept, argued for, and re-runnable.
    InScope(&'static MutantsTarget),
    /// A file the record accounts for with a `not-measured:` line. It has no
    /// `MutantsTarget` — by construction, because
    /// `every_file_in_the_scope_is_actually_measured` requires a scope entry to
    /// be a measured block, so a file joins the scope *with* its sweep.
    Queued {
        path: String,
        slug: String,
        why: String,
    },
}

impl Addressed {
    fn path(&self) -> &str {
        match self {
            Addressed::InScope(target) => target.path,
            Addressed::Queued { path, .. } => path,
        }
    }

    fn slug(&self) -> &str {
        match self {
            Addressed::InScope(target) => target.slug,
            Addressed::Queued { slug, .. } => slug,
        }
    }

    /// The line printed under the file's name: the argument for running it, or
    /// the argument the record already records for not having run it.
    fn header(&self) -> String {
        match self {
            Addressed::InScope(target) => format!("in scope because: {}", target.because),
            Addressed::Queued { why, .. } => format!("not yet measured -- {why}"),
        }
    }
}

/// The name a queued file answers to: its file stem.
///
/// `remu64/src/engine/instructions/control_flow.rs` is `control_flow`, which is
/// the same shape as every hand-written slug in [`MUTANTS_SCOPE`] and is what a
/// user types without being told. `addressable_names_are_unambiguous` checks
/// that no two files in the tree, and no file and scope slug, collide on it.
fn queued_slug(path: &str) -> &str {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .strip_suffix(".rs")
        .unwrap_or(path)
}

/// Does this command-line name mean this file?
///
/// Three spellings, because all three are things a person types and none of
/// them is ambiguous: the slug (`control_flow`), the workspace-relative path
/// (`remu64/src/engine/instructions/control_flow.rs`), and the bare file name
/// (`control_flow.rs`), which is how the record's own prose and every report
/// under `.superpowers/` refers to these files.
/// `addressable_names_are_unambiguous` is what keeps the short two from
/// colliding.
fn names_file(name: &str, path: &str, slug: &str) -> bool {
    name == slug || name == path || path.rsplit('/').next() == Some(name)
}

/// Resolve one command-line name against the scope first and the record's
/// queue second.
///
/// Both kinds accept all three spellings — the scope has always taken a slug or
/// a path, and the queue should not be stricter than the scope.
fn address(name: &str, record: &Record) -> Option<Addressed> {
    if let Some(target) = MUTANTS_SCOPE
        .iter()
        .find(|t| names_file(name, t.path, t.slug))
    {
        return Some(Addressed::InScope(target));
    }
    record
        .not_measured
        .iter()
        .find(|n| names_file(name, &n.path, queued_slug(&n.path)))
        .map(|n| Addressed::Queued {
            path: n.path.clone(),
            slug: queued_slug(&n.path).to_string(),
            why: n.why.clone(),
        })
}

/// What a run says about the record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Verdict {
    /// Survivors the run produced that the record does not name. **This is the
    /// failure**: something in this tree can now be changed without a test
    /// noticing, and nobody has argued for it.
    unrecorded: Vec<String>,
    /// Survivors the record names that the run did not produce. Deliberately
    /// **not** a failure: it means a gap got closed, and failing the run for
    /// that would punish the fix. It is reported so the stale line gets deleted.
    fixed: Vec<String>,
}

impl Verdict {
    fn passes(&self) -> bool {
        self.unrecorded.is_empty()
    }
}

fn compare(recorded: &[RecordedSurvivor], produced: &[String]) -> Verdict {
    let recorded_set: BTreeSet<&str> = recorded.iter().map(|s| s.mutant.as_str()).collect();
    let produced_set: BTreeSet<&str> = produced.iter().map(String::as_str).collect();
    Verdict {
        unrecorded: produced_set
            .difference(&recorded_set)
            .map(|s| (*s).to_string())
            .collect(),
        fixed: recorded_set
            .difference(&produced_set)
            .map(|s| (*s).to_string())
            .collect(),
    }
}

/// Read one of `cargo mutants`' outcome files into normalised mutant lines.
///
/// A missing file is an error rather than an empty list: "no survivors" and
/// "the run never got far enough to say" must not look the same.
fn read_outcome(dir: &Path, name: &str) -> Result<Vec<String>, String> {
    let path = dir.join(name);
    let text = std::fs::read_to_string(&path).map_err(|err| {
        format!(
            "could not read {}: {err}\nThe run did not produce an outcome file, so there \
             is nothing to compare. Re-run without --recheck.",
            path.display()
        )
    })?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(normalize_mutant)
        .collect())
}

/// The `mutants.out` directory `cargo mutants` writes under `--output`.
fn outcome_dir(out_dir: &Path) -> PathBuf {
    out_dir.join("mutants.out")
}

fn read_counts(dir: &Path) -> Result<(Counts, Vec<String>), String> {
    let caught = read_outcome(dir, "caught.txt")?;
    let missed = read_outcome(dir, "missed.txt")?;
    let unviable = read_outcome(dir, "unviable.txt")?;
    let timeout = read_outcome(dir, "timeout.txt")?;
    let counts = Counts {
        generated: caught.len() + missed.len() + unviable.len() + timeout.len(),
        caught: caught.len(),
        missed: missed.len(),
        unviable: unviable.len(),
        timeout: timeout.len(),
    };
    Ok((counts, missed))
}

// ---------------------------------------------------------------------------
// "Did this run actually happen?" — the check that `unviable` is a measurement
// ---------------------------------------------------------------------------
//
// [`Counts`] above argues at length that an `unviable` mutant must not be
// folded into `caught`, because a mutant that did not compile is one no test
// ever ran against. That argument has a hole, and a run on 2026-09-06 fell
// straight through it.
//
// The host's system drive filled to 635 MB free. Windows could then no longer
// start a process, so **192 consecutive mutants failed with
// `STATUS_DLL_INIT_FAILED` (-1073741502) before `rustc` was reached**.
// cargo-mutants correctly reported "the build did not succeed", which it scores
// as `unviable` — the only category it has for that. The outcome files then
// said `caught=3 missed=0 unviable=193`, which *adds up*, contains no survivor
// the record does not name, and would have made `cargo xtask mutants` print
// `ok: every survivor is one the record names and argues for`.
//
// A green verdict over 192 mutants that were never compiled is precisely this
// project's fourth rule — a test that cannot fail — reappearing inside the
// machine built to enforce it. So the distinction `Counts` draws needs one more
// notch:
//
//   * `caught`   — it compiled, a test ran, the test failed. Measured.
//   * `missed`   — it compiled, every test ran, all passed. Measured.
//   * `unviable` — it was compiled and **rejected**. Measured, differently.
//   * *nothing at all* — the compiler never ran. **Not a measurement**, and
//     not a category cargo-mutants has, so this is where it has to be caught.
//
// The evidence is in the per-mutant logs, which cargo-mutants ends with
// `*** result: {Exit:?}` for each phase. Its `Exit` enum is `Success`,
// `Failure(i32)`, `Timeout`, `Signalled(i32)` and `Other`, so the rule below
// reads off it directly rather than pattern-matching on prose.

/// cargo's exit status when it ran to completion and something *underneath* it
/// failed — a compile error, or a failing test.
///
/// This is the one failing code that means the measurement happened. Every
/// other one means cargo, or the toolchain under it, never got far enough to
/// judge anything.
const CARGO_RAN_AND_JUDGED: &str = "101";

/// Whether one `*** result:` value means the tool it names **never ran**.
///
/// `Timeout` is deliberately *not* a never-ran: it is cargo-mutants' own
/// outcome for a mutant that built and then hung, which is a real measurement
/// and is counted in its own column. `Signalled(..)` and `Other` are, because
/// neither is a verdict about the mutant.
fn phase_never_ran(status: &str) -> bool {
    match status.trim() {
        "Success" | "Timeout" => false,
        other => match other
            .strip_prefix("Failure(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            Some(code) => code.trim() != CARGO_RAN_AND_JUDGED,
            // `Signalled(9)`, `Other`, and anything a future cargo-mutants
            // adds. Unknown is treated as never-ran on purpose: the safe
            // default for a gate is to refuse and be told, not to pass.
            None => true,
        },
    }
}

/// The first phase in one mutant's log whose tool never ran, if any.
fn log_never_ran(log: &str) -> Option<&str> {
    log.lines()
        .filter_map(|line| line.trim().strip_prefix("*** result: "))
        .find(|status| phase_never_ran(status))
}

/// Every log in a finished run whose cargo never ran, as `(log file, status)`.
///
/// Reads the whole `log/` directory rather than only the logs of mutants scored
/// `unviable`, because the mutant-to-filename mapping is cargo-mutants' own
/// business and guessing it is how a check like this quietly stops matching. A
/// launch failure anywhere in the run is worth refusing over regardless of
/// which column it landed in — including in `baseline.log`.
fn runs_that_never_happened(log_dir: &Path) -> Result<Vec<(String, String)>, String> {
    let entries = std::fs::read_dir(log_dir).map_err(|err| {
        format!(
            "could not read {}: {err}\nWithout the per-mutant logs there is no way to \
             tell a mutant that was compiled and rejected from one the compiler never \
             ran on, so the run cannot be adjudicated.",
            log_dir.display()
        )
    })?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("reading {}: {err}", log_dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("log") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("could not read {}: {err}", path.display()))?;
        if let Some(status) = log_never_ran(&text) {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            found.push((name, status.to_string()));
        }
    }
    found.sort();
    Ok(found)
}

/// The message for a run that did not happen. Separate from the IO above so the
/// wording — which is the whole point of the check — is testable.
fn never_ran_failure(path: &str, never: &[(String, String)]) -> String {
    let mut detail = format!(
        "{path}: {} of this run's phases never ran at all.\n\n",
        never.len()
    );
    for (name, status) in never.iter().take(5) {
        detail.push_str(&format!("  {name}: *** result: {status}\n"));
    }
    if never.len() > 5 {
        detail.push_str(&format!("  ... and {} more\n", never.len() - 5));
    }
    detail.push_str(
        "\nThese are not `unviable` mutants. An unviable mutant was compiled and \
         rejected; these were never compiled, because cargo — or the toolchain under \
         it — could not be started. cargo-mutants has no column for that, so it scores \
         them `unviable`, the counts add up, no survivor appears, and this command \
         would otherwise print `ok` over mutants nothing was ever run against. That is \
         a test that cannot fail, which is the one defect this whole record exists to \
         find.\n\nThe run is void. Fix the host — on Windows, exit -1073741502 is \
         STATUS_DLL_INIT_FAILED, which a full system drive produces because the \
         pagefile cannot grow — and measure it again. Do not record it.",
    );
    detail
}

/// A block a human can paste into the record, for a file that has none yet.
fn suggest_block(path: &str, counts: &Counts, missed: &[String]) -> String {
    let mut out = format!(
        "file: {path}\nmeasured: <date> commit <sha>\ncounts: {}\n",
        counts.render()
    );
    for mutant in missed {
        out.push_str(&format!(
            "survivor: {mutant}\nreason: <a real gap and the test that should exist, or \
             why this mutation is unobservable>\n"
        ));
    }
    out
}

/// `cargo xtask mutants [--recheck] [slug...]`.
fn run_mutants(args: &[String]) -> ExitCode {
    let mut recheck = false;
    let mut wanted: Vec<&str> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--recheck" => recheck = true,
            other if other.starts_with('-') => {
                eprintln!("xtask: `mutants` does not take `{other}`");
                usage();
                return ExitCode::from(2);
            }
            other => wanted.push(other),
        }
    }

    let root = workspace_root();
    let record_path = record_path();
    let text = match std::fs::read_to_string(&record_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("xtask: could not read {}: {err}", record_path.display());
            return ExitCode::from(1);
        }
    };
    let record = match parse_record(&text) {
        Ok(record) => record,
        Err(why) => {
            return fail_with(
                "MUTATION RECORD MALFORMED",
                &format!("{} is malformed:\n  {why}", record_path.display()),
                1,
            );
        }
    };

    // Selection happens after the record is parsed, and that ordering is the
    // whole of this command's new vocabulary: a name is resolved against the
    // scope *and* against the record's `not-measured:` queue, so the files
    // the record argues about are things the command can be asked about.
    //
    // With no argument the selection is still the scope alone, deliberately.
    // The queue is thousands of mutants and over a hundred hours; a bare `cargo xtask
    // mutants` must not be able to start it by accident.
    let selected: Vec<Addressed> = if wanted.is_empty() {
        MUTANTS_SCOPE.iter().map(Addressed::InScope).collect()
    } else {
        let mut selected = Vec::new();
        for name in &wanted {
            match address(name, &record) {
                Some(target) => selected.push(target),
                None => {
                    eprintln!(
                        "xtask: `{name}` is neither in the mutation scope nor accounted for \
                         in {}. The scope holds:",
                        record_path.display()
                    );
                    for target in MUTANTS_SCOPE {
                        eprintln!("  {:<14} {}", target.slug, target.path);
                    }
                    eprintln!("and the record's not-measured queue holds, in its own order:");
                    for entry in &record.not_measured {
                        eprintln!("  {:<20} {}", queued_slug(&entry.path), entry.path);
                    }
                    return ExitCode::from(2);
                }
            }
        }
        selected
    };

    let cargo = cargo_bin();
    let mut failures: Vec<String> = Vec::new();
    // What the summary line is allowed to claim. A `--recheck` of a queued file
    // skips, and a run in which *everything* skipped compared nothing -- so it
    // must not print the same "every survivor is accounted for" line a real
    // comparison prints. A pass line that appears whether or not anything was
    // measured is this project's fourth rule in the reporting layer.
    let mut compared = 0usize;
    let mut skipped = 0usize;

    for target in &selected {
        let out_dir = root.join("target").join("mutants").join(target.slug());
        eprintln!("\n== {} ==", target.path());
        eprintln!("{}", target.header());

        if recheck_decision(target.path(), &record, recheck) == RecheckDecision::SkipNotMeasured {
            eprintln!(
                "skip: --recheck was asked and the record has no run to compare. The record \
                 says this file was never measured, and why."
            );
            skipped += 1;
            continue;
        }

        if !recheck {
            // cargo-mutants requires the parent of --output to exist.
            if let Err(err) = std::fs::create_dir_all(&out_dir) {
                eprintln!("xtask: could not create {}: {err}", out_dir.display());
                return ExitCode::from(1);
            }
            // Its build directories are this workspace's build artifacts, and
            // there are four of them at several gigabytes each. Keeping them
            // beside `target/` rather than on the system drive is what stops a
            // multi-hour sweep from dying on a full C:.
            let scratch = root.join("target").join("mutants").join("scratch");
            if let Err(err) = std::fs::create_dir_all(&scratch) {
                eprintln!("xtask: could not create {}: {err}", scratch.display());
                return ExitCode::from(1);
            }

            let args = mutants_args(target.path(), &out_dir);
            eprintln!("$ cargo {}", args.join(" "));
            let started = Instant::now();
            let mut command = Command::new(&cargo);
            command.args(&args);
            for (key, value) in ORACLE_STRICT_ENV {
                command.env(key, value);
            }
            for key in ["TMP", "TEMP", "TMPDIR"] {
                command.env(key, &scratch);
            }
            // And the one environment variable that silently voids the whole
            // run, removed rather than trusted.
            //
            // cargo-mutants copies the source tree into N build directories and
            // runs one mutant in each. That only means anything if each build
            // directory builds into its own `target/`. `CARGO_TARGET_DIR` (and
            // `CARGO_BUILD_TARGET_DIR`) is inherited by every one of those
            // cargos, and points all N at the *same* directory — and cargo's
            // artifact hashes do not include the source path, so all N write
            // the same `differential-<hash>.exe`. The four jobs then serialise
            // on "Blocking waiting for file lock on build directory", and,
            // worse, `cargo test --no-run` for one mutant and `cargo test` for
            // it are two separate commands: another mutant's build lands
            // between them and the test phase runs *that* mutant's binaries.
            //
            // Every phase starts, every phase exits 0, nothing is `unviable`,
            // and the verdicts are of a suite built from a source nobody
            // scored. On 2026-09-06 that produced a full 197-mutant run of
            // data_transfer.rs reporting caught=193 missed=4 unviable=0 whose
            // four survivors were re-injected by hand afterwards and were all
            // caught by `stack32::pusha_and_popa` in seconds. `runs_that_never_
            // happened` cannot see this one: those runs really happened.
            for key in ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"] {
                if let Ok(value) = std::env::var(key) {
                    eprintln!(
                        "xtask: {key} is set to {value} and has been removed from this run's \
                         environment. All of cargo-mutants' build directories would otherwise \
                         share one target directory, and a shared target directory makes the \
                         run's verdicts meaningless without making it fail."
                    );
                }
                command.env_remove(key);
            }
            // The exit code is deliberately not treated as the verdict:
            // cargo-mutants exits non-zero merely because mutants survived,
            // which is the normal case here and is what the record adjudicates.
            match command.status() {
                Ok(status) => eprintln!(
                    "-- cargo mutants exited {} in {:.1}s --",
                    status.code().unwrap_or(-1),
                    started.elapsed().as_secs_f64()
                ),
                Err(err) => {
                    eprintln!("xtask: could not launch `{cargo}`: {err}");
                    return ExitCode::from(1);
                }
            }
        }

        let dir = outcome_dir(&out_dir);

        // Before any count is believed: did this run happen? A host that cannot
        // start a process scores every mutant `unviable`, which adds up and
        // names no survivor. See `runs_that_never_happened`.
        match runs_that_never_happened(&dir.join("log")) {
            Ok(never) if !never.is_empty() => {
                failures.push(never_ran_failure(target.path(), &never));
                continue;
            }
            Ok(_) => {}
            Err(why) => {
                failures.push(format!("{}: {why}", target.path()));
                continue;
            }
        }

        let (counts, missed) = match read_counts(&dir) {
            Ok(pair) => pair,
            Err(why) => {
                failures.push(format!("{}: {why}", target.path()));
                continue;
            }
        };
        eprintln!("run:      {}", counts.render());

        // A run that generated nothing measured nothing, and must not be
        // offered as a block anybody could paste.
        //
        // `runs_that_never_happened` cannot see this one, and the reason is
        // worth stating: it looks for per-mutant logs showing a mutant the
        // compiler never ran on, so an **empty** log directory is zero such
        // mutants and reads as clean. Measured 2026-09-07 — a sweep died during
        // its tree copy, left an empty log directory, and this command printed
        // `generated=0 caught=0 missed=0 unviable=0 timeout=0` followed by a
        // paste-ready block. The record's parser would have accepted it: the
        // counts sum to `generated`, and a block naming no survivor satisfies
        // `missed=0`. `memory.rs` would then have been "measured".
        if let Some(why) = a_run_that_generated_nothing(target.path(), counts.generated, &dir) {
            failures.push(why);
            continue;
        }

        let Some(recorded) = record.file(target.path()) else {
            let extra = if record.is_not_measured(target.path()) {
                format!(
                    "\n{} is currently listed under `not-measured:`. This run measured \
                     it, so remove that line and paste the block below in its place.",
                    target.path()
                )
            } else {
                String::new()
            };
            failures.push(format!(
                "{} has no block in {}.{extra}\n\nPaste and fill in:\n\n{}",
                target.path(),
                record_path.display(),
                suggest_block(target.path(), &counts, &missed)
            ));
            continue;
        };
        eprintln!(
            "recorded: {}  ({})",
            recorded.counts.render(),
            recorded.measured
        );
        if recorded.counts != counts {
            eprintln!(
                "note: the recorded counts are stale — refresh them and the `measured:` \
                 line. Only the survivor identities decide the verdict."
            );
        }

        let verdict = compare(&recorded.survivors, &missed);
        for mutant in &verdict.fixed {
            eprintln!(
                "note: recorded survivor no longer survives — delete its two lines from \
                 the record:\n        {mutant}"
            );
        }
        if verdict.passes() {
            compared += 1;
            eprintln!("ok: every survivor is one the record names and argues for");
        } else {
            let mut detail = format!(
                "{} produced {} survivor(s) the record does not name:\n",
                target.path(),
                verdict.unrecorded.len()
            );
            for mutant in &verdict.unrecorded {
                detail.push_str(&format!("  {mutant}\n"));
            }
            detail.push_str(
                "\nEach of these is source that can be changed with the whole suite still \
                 green. Either write the test that notices it, or add it to \
                 remu64/tests/mutants.recorded with the argument for why the mutation is \
                 unobservable. Adding it with no argument is the thing this record exists \
                 to prevent.",
            );
            failures.push(detail);
        }
    }

    if failures.is_empty() {
        match (compared, skipped) {
            (0, 0) => eprintln!("\nmutants: nothing was selected, so nothing was compared"),
            (0, n) => eprintln!(
                "\nmutants: nothing was compared -- all {n} file(s) selected are recorded \
                 `not-measured:` and --recheck has no run of them to read"
            ),
            (c, 0) => {
                eprintln!("\nmutants: every survivor is accounted for, over {c} measured file(s)")
            }
            (c, n) => eprintln!(
                "\nmutants: every survivor is accounted for, over {c} measured file(s); \
                 {n} not-measured file(s) skipped"
            ),
        }
        return ExitCode::SUCCESS;
    }
    fail_with("MUTATION RECORD MISMATCH", &failures.join("\n\n"), 1)
}

/// What the host can offer the differential oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HostFacts {
    /// The oracle allocates and marks its stub executable through the Win32
    /// API; the whole module is `cfg(windows)`.
    windows: bool,
    /// It assembles x86-64 and jumps into it.
    x86_64: bool,
    /// The 256-bit cases need it, and `REMU64_REQUIRE_AVX=1` turns its absence
    /// from a skip into a panic.
    avx: bool,
    /// The Mode32 oracle leaves long mode through a far jump into a 32-bit code
    /// segment and returns through a `retf`; without such a descriptor its
    /// cases skip, and `REMU64_REQUIRE_MODE32=1` turns that skip into a panic.
    ///
    /// Unlike `avx`, this one is **not measured here, and the difference
    /// matters**. Asking the question means executing `LAR` on the excursion's
    /// selector, and this binary is `#![forbid(unsafe_code)]` with no
    /// dependencies — neither of which is worth trading for an earlier error
    /// message. So what `detect` records is the *necessary* condition it can
    /// establish, and the sufficient one is enforced where the machine is
    /// actually in hand: `REMU64_REQUIRE_MODE32=1` on the test step, which
    /// fails the gate loudly on a host whose descriptor turns out to be
    /// missing. Read this term as "the excursion is not impossible by
    /// construction here", not as "this host has the segment".
    mode32: bool,
    /// `cargo semver-checks` answers `--version`: the `api` step (wave 6)
    /// cannot run without it, and a step that cannot run must be a refusal
    /// here rather than a skip there — the same argument as AVX, for a tool
    /// instead of a CPU bit.
    semver_checks: bool,
    /// `python -c "import pefile"` (or `python3`, or `py -3`) exits 0: the
    /// `pefile` legs of `rdex/tests/pe_provenance_host_oracle.rs` — the
    /// reference implementation of the import-hash and Rich-header
    /// conventions — cannot run without it, and under
    /// `RDEX_REQUIRE_PE_PROVENANCE_ORACLE=1` they red by name at step 5,
    /// twenty minutes in. The pre-flight exists to say that at `[1/6]`
    /// (wave 6 task 4, fix round 1, M2): a pip package, the first gate
    /// requirement outside cargo, MSVC and the SDK, named with its install
    /// line like `cargo-semver-checks` above.
    pefile: bool,
    /// The images of `GATE_IMAGES` in `rdex/tests/symbol_store/mod.rs` whose
    /// PDB, by the exact name, GUID and age of the image's `RSDS` record, no
    /// root of the local symbol store holds — one line each, with the
    /// `symchk` command that fetches it (task HOS). The strict PDB legs of
    /// three rdex oracles compare against these PDBs, and under their
    /// `RDEX_REQUIRE_*` variables a missing one is a failure at step 5 — or,
    /// before task HOS, a leg that read zero and stayed green. Keyed by the
    /// image, not the PDB name, because `System32\combase.dll` and
    /// `SysWOW64\combase.dll` both name `combase.pdb` with different keys,
    /// and a monthly update changes every key while every name stays (fix
    /// round 1).
    missing_pdbs: Vec<String>,
    /// The images of `GATE_IMAGES` whose PDB key could not be read at all
    /// (the image is not on this host, or its `RSDS` record is not there or
    /// not well formed), one line each — counted apart from `missing_pdbs`,
    /// because no store could answer for them (fix round 2).
    unreadable_pdb_keys: Vec<String>,
    /// How many images' PDBs were found by their exact key.
    verified_pdbs: usize,
    /// The roots `missing_pdbs` was looked for in: `RDEX_SYMBOL_STORE`'s,
    /// else the `DEFAULT_ROOTS` of the same file.
    symbol_roots: Vec<String>,
    /// `origin/main` or `main` resolves in this clone (R11 fix round 3). The
    /// `api` step holds `rdex/facts.recorded` to the copy the branch
    /// inherited from what was pushed and from what a green gate on `main`
    /// published; with neither ref there is nothing pushed and no `main` to
    /// publish from, and a guard that measured nothing must be a refusal
    /// here, not a pass or a red at step 6.
    published_ref: bool,
    /// Every failed check of the Windows metadata store the R9 oracles read
    /// (task R9, slice T0), one line each and every one at once: a pinned
    /// file missing, a file whose SHA-256 is not the one `PINNED` in
    /// `rdex/tests/win32_metadata/mod.rs` gives, and a `SHA256SUMS` line
    /// that is absent, malformed or says another digest. The files are
    /// under the Windows SDK licence and are placed by hand, so a host
    /// without them is refused here, at `[1/N]`, and never a leg that
    /// skipped under the gate.
    metadata_problems: Vec<String>,
    /// How many pinned files were verified.
    verified_metadata: usize,
    /// The store checked: `RDEX_WIN32_METADATA`, else the `DEFAULT_ROOT` of
    /// the same file.
    metadata_root: String,
}

impl HostFacts {
    fn detect() -> Self {
        Self::detect_with(metadata_store_root(
            std::env::var("RDEX_WIN32_METADATA").ok(),
            WIN32_METADATA_SOURCE,
        ))
    }

    /// [`HostFacts::detect`] with the metadata store's root handed in, so a
    /// test can run the real detection against a scratch store and hold the
    /// wiring from the store check into `preflight` (fix round 1, M5): a
    /// `detect` that stopped carrying the check would move the refusal from
    /// `[1/N]` to step 5, and every test that builds `HostFacts` by hand would
    /// stay green.
    fn detect_with(metadata_root: Result<String, String>) -> Self {
        let (metadata_root, metadata) = metadata_facts(metadata_root);
        let symbol_roots = symbol_store_roots();
        let check = check_gate_pdbs(&symbol_roots);
        HostFacts {
            windows: cfg!(windows),
            x86_64: cfg!(target_arch = "x86_64"),
            avx: host_has_avx(),
            // Compatibility mode is an x86-64 processor mode, and the selector
            // the excursion uses is the one Windows keeps for 32-bit user code.
            // See the field's doc for why this is a necessary condition rather
            // than a measurement.
            mode32: cfg!(windows) && cfg!(target_arch = "x86_64"),
            semver_checks: semver_checks_version().is_some(),
            pefile: pefile_version().is_some(),
            missing_pdbs: check.missing,
            unreadable_pdb_keys: check.unreadable,
            verified_pdbs: check.verified,
            symbol_roots,
            published_ref: published_ref_present(&workspace_root()),
            metadata_problems: metadata.problems,
            verified_metadata: metadata.verified,
            metadata_root,
        }
    }
}

/// The file that says which images the strict PDB legs compare and where
/// the store is looked for (task HOS). Compiled in, so the pre-flight and
/// the legs read one list.
const SYMBOL_STORE_SOURCE: &str = include_str!("../../rdex/tests/symbol_store/mod.rs");

/// The Microsoft public symbol server, the only one the store is fetched
/// from.
const SYMBOL_SERVER: &str = "https://msdl.microsoft.com/download/symbols";

/// The string literals of `pub const {name}: &[&str] = &[ ... ];` in
/// `source`, one per line, with `\\` read as `\`. Empty when the constant is
/// not there — which `the_symbol_store_lists_are_read_from_their_file`
/// refuses.
fn const_string_list(source: &str, name: &str) -> Vec<String> {
    let header = format!("pub const {name}: &[&str] = &[");
    let Some(start) = source.find(&header) else {
        return Vec::new();
    };
    let body = &source[start + header.len()..];
    let body = &body[..body.find("];").unwrap_or(body.len())];
    body.split('"')
        .skip(1)
        .step_by(2)
        .map(|literal| literal.replace("\\\\", "\\"))
        .collect()
}

/// `RDEX_SYMBOL_STORE`'s `;`-separated roots when it is set, else the
/// `DEFAULT_ROOTS` of `rdex/tests/symbol_store/mod.rs` — the rule the legs
/// use.
fn symbol_store_roots() -> Vec<String> {
    match std::env::var("RDEX_SYMBOL_STORE") {
        Ok(value) => value
            .split(';')
            .map(str::trim)
            .filter(|root| !root.is_empty())
            .map(str::to_string)
            .collect(),
        Err(_) => const_string_list(SYMBOL_STORE_SOURCE, "DEFAULT_ROOTS"),
    }
}

/// The PDB file name and the store key (`<GUID><age>`, uppercase hex, the
/// age unpadded — `symstore`'s spelling, and `symbol_store::pdb_key`'s) the
/// image's CodeView `RSDS` debug record names. Plain byte parsing of the PE
/// headers, the section table and the debug directory: xtask has no
/// dependencies, and this is all of the format the question needs.
fn rsds_key(image: &[u8]) -> Result<(String, String), String> {
    let u16_at = |at: usize| {
        image
            .get(at..at.saturating_add(2))
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or_else(|| format!("truncated at {at:#x}"))
    };
    let u32_at = |at: usize| {
        image
            .get(at..at.saturating_add(4))
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| format!("truncated at {at:#x}"))
    };
    if image.get(..2) != Some(b"MZ") {
        return Err("no MZ header".into());
    }
    let pe = u32_at(0x3C)? as usize;
    if image.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") {
        return Err("no PE signature".into());
    }
    let sections = u16_at(pe + 6)? as usize;
    let optional_size = u16_at(pe + 20)? as usize;
    let optional = pe + 24;
    // Where the data directories start inside the optional header, and where
    // `NumberOfRvaAndSizes` is (fix round 2: a short optional header, or one
    // declaring fewer than seven directories, has no debug entry, and the
    // bytes past it are the section table).
    let (directories_at, count_at) = match u16_at(optional)? {
        0x10B => (96, 92),
        0x20B => (112, 108),
        magic => return Err(format!("optional header magic {magic:#x}")),
    };
    const DEBUG: usize = 6;
    let debug_entry_end = directories_at + (DEBUG + 1) * 8;
    if optional_size < debug_entry_end || (u32_at(optional + count_at)? as usize) <= DEBUG {
        return Err("no debug directory entry".into());
    }
    let entry = optional + directories_at + DEBUG * 8;
    let (debug_rva, debug_size) = (u32_at(entry)?, u32_at(entry + 4)?);
    if debug_rva == 0 {
        return Err("no debug directory".into());
    }
    let table = optional + optional_size;
    let file_offset = |rva: u32| -> Result<usize, String> {
        for index in 0..sections {
            let header = table + index * 40;
            let virtual_size = u32_at(header + 8)?;
            let virtual_address = u32_at(header + 12)?;
            let raw_size = u32_at(header + 16)?;
            let raw_pointer = u32_at(header + 20)?;
            let span = virtual_size.max(raw_size);
            if rva >= virtual_address && rva - virtual_address < span {
                // Fix round 2: a crafted `PointerToRawData` near `u32::MAX`
                // must be a named refusal, not an overflow panic.
                return raw_pointer
                    .checked_add(rva - virtual_address)
                    .map(|offset| offset as usize)
                    .ok_or_else(|| "section offset overflows".to_string());
            }
        }
        Err(format!("RVA {rva:#x} is in no section"))
    };
    let debug = file_offset(debug_rva)?;
    for entry in 0..(debug_size as usize / 28) {
        let at = debug.saturating_add(entry * 28);
        if u32_at(at.saturating_add(12))? != 2 {
            continue; // not IMAGE_DEBUG_TYPE_CODEVIEW
        }
        let size = u32_at(at.saturating_add(16))? as usize;
        let record = u32_at(at.saturating_add(24))? as usize;
        let bytes = image
            .get(record..record.saturating_add(size))
            .ok_or("the CodeView record is past the end of the file")?;
        if bytes.len() < 25 || &bytes[..4] != b"RSDS" {
            continue;
        }
        let g = &bytes[4..20];
        let age = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let path = &bytes[24..];
        let path = &path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())];
        let path = String::from_utf8_lossy(path);
        let name = path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_string();
        if name.is_empty() {
            return Err("the RSDS record names no file".into());
        }
        let key = format!(
            "{:08X}{:04X}{:04X}{}{age:X}",
            u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
            u16::from_le_bytes([g[4], g[5]]),
            u16::from_le_bytes([g[6], g[7]]),
            g[8..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>()
        );
        return Ok((name, key));
    }
    Err("no RSDS record in the debug directory".into())
}

/// The pre-flight's line about the store when it passed: how many images'
/// PDBs were verified by their exact key, and in which roots (task HOS fix
/// round 1) — so a log says which store the PDB legs measured against.
fn symbol_store_pass_line(facts: &HostFacts) -> String {
    format!(
        "symbol store: the PDBs of {} image(s) verified by name, GUID and age in {}",
        facts.verified_pdbs,
        facts.symbol_roots.join("; ")
    )
}

/// What [`check_gate_pdbs`] found: the images whose PDB is held by its exact
/// key, one line per image whose PDB is not (with the command that fetches
/// it), and one line per image whose key could not be read at all — counted
/// apart, because "the store lacks it" is not what a missing or malformed
/// image means (fix round 2).
#[derive(Debug, Default)]
struct StoreCheck {
    verified: usize,
    missing: Vec<String>,
    unreadable: Vec<String>,
}

/// Every image of `GATE_IMAGES` checked against `roots`. The fetch command
/// on a missing line names the first root searched as the downstream store
/// (fix round 2: it named `D:\remu64-symbols` whatever `RDEX_SYMBOL_STORE`
/// said), or the default store when there is no root at all.
fn check_gate_pdbs(roots: &[String]) -> StoreCheck {
    let mut check = StoreCheck::default();
    let downstream = roots.first().map_or("D:\\remu64-symbols", String::as_str);
    for image in const_string_list(SYMBOL_STORE_SOURCE, "GATE_IMAGES") {
        let key = std::fs::read(&image)
            .map_err(|e| format!("cannot be read: {e}"))
            .and_then(|bytes| rsds_key(&bytes));
        match key {
            Ok((name, key)) => {
                let held = roots
                    .iter()
                    .any(|root| Path::new(root).join(&name).join(&key).join(&name).is_file());
                if held {
                    check.verified += 1;
                } else {
                    check.missing.push(format!(
                        "{image} needs {name}\\{key} — symchk \"{image}\" /s \"srv*{downstream}*{SYMBOL_SERVER}\""
                    ));
                }
            }
            Err(why) => check.unreadable.push(format!("{image}: {why}")),
        }
    }
    check
}

/// The file that pins the Windows metadata store the R9 oracles read: its
/// `PINNED` list (name, SHA-256, NuGet package and version) and its
/// `DEFAULT_ROOT` (task R9, slice T0). Compiled in, so the pre-flight and the
/// legs read one list, and that list is in the tree the gate digests.
const WIN32_METADATA_SOURCE: &str = include_str!("../../rdex/tests/win32_metadata/mod.rs");

/// The store's own manifest, written by `sha256sum`.
const METADATA_MANIFEST: &str = "SHA256SUMS";

/// The string literal of `pub const {name}: &str = "...";` in `source`, with
/// `\\` read as `\`, or `None` when the constant is not there in that shape.
fn const_str(source: &str, name: &str) -> Option<String> {
    let header = format!("pub const {name}: &str = \"");
    let start = source.find(&header)? + header.len();
    let body = &source[start..];
    Some(body[..body.find("\";")?].replace("\\\\", "\\"))
}

/// The string literals of `pub const {name}: &[(&str, ...)] = &[ ... ];` in
/// `source`, `width` per entry, with `\\` read as `\`. Empty when the constant
/// is not there, or its literals do not divide into entries of `width` — so a
/// reshaped list reads as no list, which the pre-flight refuses rather than
/// passing a store checked against nothing.
fn const_string_tuples(source: &str, name: &str, width: usize) -> Vec<Vec<String>> {
    let header = format!("pub const {name}: &[(");
    let Some(start) = source.find(&header) else {
        return Vec::new();
    };
    let body = &source[start..];
    let Some(open) = body.find("= &[") else {
        return Vec::new();
    };
    let body = &body[open + 4..];
    let body = &body[..body.find("];").unwrap_or(body.len())];
    let literals: Vec<String> = body
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|literal| literal.replace("\\\\", "\\"))
        .collect();
    if width == 0 || !literals.len().is_multiple_of(width) {
        return Vec::new();
    }
    literals.chunks(width).map(<[String]>::to_vec).collect()
}

/// `RDEX_WIN32_METADATA` (`from_env`) when it is set, else the
/// `DEFAULT_ROOT` of `rdex/tests/win32_metadata/mod.rs` (`source`) — the rule
/// the legs use. A `DEFAULT_ROOT` that is not a plain, non-empty `&str`
/// literal (a raw string, say) is a named problem, never the empty path the
/// files would then be looked for under (fix round 1, M4).
fn metadata_store_root(from_env: Option<String>, source: &str) -> Result<String, String> {
    match from_env {
        Some(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => const_str(source, "DEFAULT_ROOT")
            .filter(|root| !root.is_empty())
            .ok_or_else(|| {
                "DEFAULT_ROOT in rdex/tests/win32_metadata/mod.rs is not a plain, non-empty `&str` literal (reshaped?), so there is no store to check; set RDEX_WIN32_METADATA or restore its shape".to_string()
            }),
    }
}

/// The store's root as the pass line and the refusal name it, and what
/// [`check_metadata_store`] found there; a root that could not be read is
/// itself the one problem.
fn metadata_facts(root: Result<String, String>) -> (String, MetadataCheck) {
    match root {
        Ok(root) => {
            let check = check_metadata_store(
                Path::new(&root),
                &const_string_tuples(WIN32_METADATA_SOURCE, "PINNED", 3),
            );
            (root, check)
        }
        Err(why) => (
            "(no root)".to_string(),
            MetadataCheck {
                verified: 0,
                problems: vec![why],
            },
        ),
    }
}

/// The SHA-256 round constants (FIPS 180-4 §4.2.2).
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The SHA-256 initial hash value (FIPS 180-4 §5.3.3).
const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// One SHA-256 compression of a 64-byte block into `state` (FIPS 180-4
/// §6.2.2).
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (t, word) in block.as_chunks::<4>().0.iter().enumerate() {
        w[t] = u32::from_be_bytes(*word);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for t in 0..64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[t])
            .wrapping_add(w[t]);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (word, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(add);
    }
}

/// SHA-256 (FIPS 180-4), hand-written because xtask has no dependencies.
/// Held by the NIST vectors in `the_sha256_is_the_nist_one`, and on every
/// gate run by agreement with the store's `SHA256SUMS`, which `sha256sum`
/// wrote.
fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;
    let (blocks, tail) = bytes.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }
    // Padding (§5.1.1): a 1 bit, zeros to 56 mod 64, the length in bits.
    let mut last = [0u8; 128];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    let end = if tail.len() < 56 { 64 } else { 128 };
    let bits = (bytes.len() as u64).wrapping_mul(8);
    last[end - 8..end].copy_from_slice(&bits.to_be_bytes());
    for block in last[..end].as_chunks::<64>().0 {
        sha256_compress(&mut state, block);
    }
    let mut digest = [0u8; 32];
    for (out, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *out = word.to_be_bytes();
    }
    digest
}

/// [`sha256`] as lowercase hex, `sha256sum`'s spelling.
fn sha256_hex(bytes: &[u8]) -> String {
    sha256(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// What [`check_metadata_store`] found: how many pinned files are verified,
/// and one line per failed check, each naming its file.
#[derive(Debug, Default)]
struct MetadataCheck {
    verified: usize,
    problems: Vec<String>,
}

/// The entries of a `sha256sum` manifest as (name, digest), and one problem
/// per line in neither of the two spellings `sha256sum` writes
/// (`<hex> *<name>` binary, `<hex>  <name>` text). A second copy of
/// `parse_manifest` in `rdex/tests/win32_metadata/mod.rs`, because xtask has
/// no dependencies; both are held to the cases in
/// `rdex/tests/win32_metadata/manifest_lines.expected` (fix round 1, M5).
fn parse_sha256sums(text: &str) -> (Vec<(String, String)>, Vec<String>) {
    let mut listed = Vec::new();
    let mut malformed = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let parsed = line.split_once(' ').and_then(|(digest, rest)| {
            let name = rest.strip_prefix('*').or_else(|| rest.strip_prefix(' '))?;
            let hex = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
            (hex && !name.is_empty()).then(|| (name.to_string(), digest.to_ascii_lowercase()))
        });
        match parsed {
            Some(entry) => listed.push(entry),
            None => malformed.push(format!(
                "{METADATA_MANIFEST} line {} is not `<sha256> *<name>`: {line:?}",
                index + 1
            )),
        }
    }
    (listed, malformed)
}

/// Every file of `pinned` (name, SHA-256, NuGet package and version) checked
/// under `root`, every failure named at once: the file exists, its SHA-256
/// is the pinned value, and the store's `SHA256SUMS` has a line for it that
/// says the same. The manifest is checked against `pinned`, never trusted
/// instead of it, so a store swapped together with its manifest is refused.
/// An empty `pinned` is itself a problem: a check against nothing is not a
/// pass.
fn check_metadata_store(root: &Path, pinned: &[Vec<String>]) -> MetadataCheck {
    let mut check = MetadataCheck::default();
    if pinned.is_empty() {
        check.problems.push(
            "PINNED in rdex/tests/win32_metadata/mod.rs reads as no list at all (reshaped?), so there is nothing to check the store against".to_string(),
        );
        return check;
    }
    let manifest = std::fs::read(root.join(METADATA_MANIFEST))
        .map_err(|e| e.to_string())
        .and_then(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string()));
    let listed = match &manifest {
        Err(why) => {
            check.problems.push(format!(
                "{METADATA_MANIFEST} in {} cannot be read ({why}), so the store says nothing about what it holds",
                root.display()
            ));
            Vec::new()
        }
        Ok(text) => {
            let (listed, malformed) = parse_sha256sums(text);
            check.problems.extend(malformed);
            listed
        }
    };
    for entry in pinned {
        let [name, digest, source] = entry.as_slice() else {
            continue;
        };
        let mut problems = Vec::new();
        match std::fs::read(root.join(name)) {
            Err(why) => problems.push(format!(
                "{name} is missing from {} ({why}); fetch {source} from nuget.org by hand",
                root.display()
            )),
            Ok(bytes) => {
                let found = sha256_hex(&bytes);
                if found != *digest {
                    problems.push(format!(
                        "{name} has SHA-256 {found}, pinned {digest}; fetch {source} from nuget.org by hand"
                    ));
                }
            }
        }
        if manifest.is_ok() {
            let lines: Vec<&String> = listed
                .iter()
                .filter(|(listed, _)| listed == name)
                .map(|(_, listed)| listed)
                .collect();
            if lines.is_empty() {
                problems.push(format!("{METADATA_MANIFEST} has no line for {name}"));
            }
            for listed in lines {
                if listed != digest {
                    problems.push(format!(
                        "{METADATA_MANIFEST} says {name} is {listed}, pinned {digest}"
                    ));
                }
            }
        }
        if problems.is_empty() && manifest.is_ok() {
            check.verified += 1;
        }
        check.problems.extend(problems);
    }
    check
}

/// The pre-flight's line about the metadata store when it passed (task R9,
/// slice T0), so a log says which store the metadata legs measured against.
fn metadata_store_pass_line(facts: &HostFacts) -> String {
    format!(
        "metadata store: {} file(s) verified by SHA-256 in {}",
        facts.verified_metadata, facts.metadata_root
    )
}

/// Whether any of [`FACTS_CLONE_REFS`] resolves to a commit in the
/// clone at `workspace` — [`HostFacts::published_ref`].
fn published_ref_present(workspace: &Path) -> bool {
    FACTS_CLONE_REFS.iter().any(|reference| {
        Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{reference}^{{commit}}"))
            .output()
            .is_ok_and(|output| output.status.success())
    })
}

/// `pefile.__version__` through the first Python that imports it —
/// `python`, `python3`, `py -3`, the same list the oracle tries — or `None`.
fn pefile_version() -> Option<String> {
    for (program, prefix) in [
        ("python", &[][..]),
        ("python3", &[][..]),
        ("py", &["-3"][..]),
    ] {
        let output = Command::new(program)
            .args(prefix)
            .args(["-c", "import pefile; print(pefile.__version__)"])
            .output();
        if let Ok(output) = output
            && output.status.success()
        {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !version.is_empty() {
                return Some(version);
            }
        }
    }
    None
}

/// `cargo semver-checks --version`, first line, when the tool is installed.
fn semver_checks_version() -> Option<String> {
    let output = Command::new(cargo_bin())
        .args(["semver-checks", "--version"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .map(|line| line.trim().to_string())
}

/// AVX as the running machine reports it.
///
/// Mirrors `host_has_avx()` in `remu64/tests/differential/avx.rs` — deliberately
/// the same detection, so the pre-flight's answer and the oracle's answer cannot
/// disagree. Off x86-64 the question does not arise and the honest answer is
/// `false`; `HostFacts::x86_64` is what names that case in the message.
fn host_has_avx() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Whether this host can run the gate meaningfully.
///
/// Takes its facts as an argument rather than detecting them, so every branch
/// can be tested from the one machine that happens to satisfy all of them.
///
/// The error text names each missing capability *and* what its absence would
/// silently subtract, because the person reading it is being told "no" by a
/// tool that could just as easily have said "ok" and skipped 122 comparisons.
fn preflight(facts: HostFacts) -> Result<(), String> {
    let mut missing = Vec::new();
    if !facts.windows {
        missing.push(
            "  - not Windows: remu64/tests/differential is \
             #![cfg(all(windows, target_arch = \"x86_64\"))], so the entire oracle \
             compiles to nothing here and its binary passes having compared nothing",
        );
    }
    if !facts.x86_64 {
        missing.push(
            "  - not x86-64: the oracle assembles the instruction under test and \
             executes it on this CPU; there is nothing to compare against on \
             another architecture",
        );
    }
    if !facts.avx {
        missing.push(
            "  - no AVX: the 256-bit cases would skip, and REMU64_REQUIRE_AVX=1 \
             turns that skip into a panic rather than a quiet `ok`",
        );
    }
    if !facts.mode32 {
        missing.push(
            "  - no compatibility mode: the Mode32 oracle far-jumps into a 32-bit \
             code segment to run the instructions that do not exist in 64-bit \
             mode at all, so here it would skip, and REMU64_REQUIRE_MODE32=1 \
             turns that skip into a panic rather than a quiet `ok`",
        );
    }
    if !facts.semver_checks {
        missing.push(
            "  - no cargo-semver-checks: the api step compares rdex's public API with the baseline commit in rdex/semver-baseline.rev, and without the tool the VectRE contract is checked by nobody. Install it with `cargo install cargo-semver-checks --locked` (0.50.0 was current on 2026-09-19); this step does not skip",
        );
    }
    if !facts.pefile {
        missing.push(
            "  - no pefile: the imphash and Rich-header legs of rdex/tests/pe_provenance_host_oracle.rs compare rdex with pefile, the reference implementation of the VirusTotal conventions, and RDEX_REQUIRE_PE_PROVENANCE_ORACLE=1 makes their skip a failure at step 5. Install it with `pip install pefile==2024.8.26` (the version the comparisons were measured against, 2026-09-19); this leg does not skip under the gate",
        );
    }
    let symbol_line = format!(
        "  - the symbol store lacks the PDB of {} image(s) the strict PDB legs compare, by the exact name, GUID and age each image's RSDS record gives (a Windows update changes every one). Roots searched: {} (RDEX_SYMBOL_STORE, `;`-separated, else DEFAULT_ROOTS in rdex/tests/symbol_store/mod.rs, whose GATE_IMAGES is the list). Fetch each from the Microsoft public symbol server with the command beside it:\n      {}\n    Under the RDEX_REQUIRE_* variables these legs fail by name at step 5; they do not skip",
        facts.missing_pdbs.len(),
        facts.symbol_roots.join("; "),
        facts.missing_pdbs.join("\n      ")
    );
    if !facts.missing_pdbs.is_empty() {
        missing.push(&symbol_line);
    }
    let unreadable_line = format!(
        "  - {} image(s) whose PDB key could not be read, so no store can be checked for them (the strict PDB legs compare these images, listed in GATE_IMAGES in rdex/tests/symbol_store/mod.rs):\n      {}",
        facts.unreadable_pdb_keys.len(),
        facts.unreadable_pdb_keys.join("\n      ")
    );
    if !facts.unreadable_pdb_keys.is_empty() {
        missing.push(&unreadable_line);
    }
    let metadata_line = format!(
        "  - the Windows metadata store {} is not the pinned one: {} problem(s), every one named. The authority is PINNED in rdex/tests/win32_metadata/mod.rs; the store's own SHA256SUMS is checked against it, never trusted instead of it (RDEX_WIN32_METADATA, else DEFAULT_ROOT in the same file):\n      {}\n    The files are under the Windows SDK licence terms: the owner places them by hand from the NuGet package named beside each, never a script, and none of them goes into git. Under RDEX_REQUIRE_WIN32_METADATA_ORACLE=1 the legs that read them fail by name at step 5; they do not skip",
        facts.metadata_root,
        facts.metadata_problems.len(),
        facts.metadata_problems.join("\n      ")
    );
    if !facts.metadata_problems.is_empty() {
        missing.push(&metadata_line);
    }
    if !facts.published_ref {
        missing.push(
            "  - neither origin/main nor main: the api step holds rdex/facts.recorded (rdex::facts' version history) to the copy this branch inherited from what was pushed and from what a green gate on main published, so without either there is nothing to compare with. Fetch or create main (`git fetch origin main:main`); this check does not skip",
        );
    }
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "this host cannot run the gate honestly:\n{}\n\n\
         The gate is not a formality that can be satisfied by a green run on a \
         machine that skipped the interesting half. Run it on an x86-64 Windows \
         host with AVX. To push without it, `git push --no-verify` — that is a \
         deliberate, visible bypass, which is the point.",
        missing.join("\n")
    ))
}

/// The step as a line a human can paste into a shell to reproduce it.
///
/// Env goes in front in `VAR=value cmd` form: that is what the project's own
/// documentation uses for `REMU64_REQUIRE_AVX`, and it keeps the failure
/// message copy-pasteable in the Git Bash the hook runs under.
fn describe(step: &Step) -> String {
    let mut line = String::new();
    for (key, value) in step.env {
        line.push_str(key);
        line.push('=');
        line.push_str(value);
        line.push(' ');
    }
    line.push_str("cargo ");
    line.push_str(&step.args.join(" "));
    for then in step.then {
        line.push_str(" && cargo ");
        line.push_str(&then.join(" "));
    }
    line
}

/// Squeeze a child's exit status into the byte this process can return.
///
/// A Windows child can exit with a value that does not fit in a byte at all
/// (`0xC0000409` for a stack-check failure, say), and a signal-derived code is
/// negative. Anything that does not fit — and anything that would truncate to
/// `0` and be read as success — becomes `1`. The gate's contract is "non-zero
/// on failure", and that must survive the narrowing.
/// The crate directories whose files the gate's result is a claim about.
///
/// Kept as data rather than discovered, so a new crate is a deliberate line in
/// this list and not a silent widening of what the digest below covers.
const DIGESTED_ROOTS: &[&str] = &[
    "remu64",
    "rdex",
    "remu64-tui",
    "remu64-protocol",
    "remu64-coverage",
    "xtask",
    // The vendored crates, both workspace members, both carrying the bound
    // on what a hostile name costs (task FUZZ fix round 1, review M4).
    "vendor",
];

/// Which extensions under [`DIGESTED_ROOTS`] decide a step's result.
///
/// `rs` alone was the whole list until this was widened, and that was
/// measurably less than the tree the result is about.
/// `remu64/tests/isa_surface.expected` — the generated authority that
/// `differential/census.rs`, `alignment_rule.rs`, `shape_equivalence.rs`,
/// `isa_surface.rs` and `cpuid_honesty_test.rs` all read with
/// `std::fs::read_to_string` **at run time**, never `include_str!` — could be
/// rewritten between the two digests and the gate still printed
/// "unchanged across the run". The result of step 5 depended on bytes the
/// digest did not see, which is the same defect as not digesting at all, with a
/// reassuring line on top of it.
///
/// An allowlist rather than "everything that is not `target/`": a new kind of
/// input under a crate directory should be a deliberate line here, where a
/// denylist would make the digest depend on whatever an editor, a profiler or a
/// crashed test left lying about. Every entry is something a step reads —
/// `expected` (the ISA surface), `recorded` (`mutants.recorded`,
/// `perf.recorded`), `list` (the coverage samples), `toml` and `lock` (which
/// dependency versions were built), `rev` (the `api` step's baseline).
///
/// `md` is deliberately absent. Prose under a crate directory changes no step's
/// result, and digesting it would turn an edit in a neighbouring window into
/// "the tree changed while the gate ran" — a false alarm on an instrument whose
/// whole value is that its alarms are true.
const DIGESTED_EXTENSIONS: &[&str] = &[
    "rs", "toml", "lock", "expected", "recorded", "list",
    // `rdex/semver-baseline.rev` (wave 6): the commit the `api` step compares
    // against, read at run time. A baseline rewritten mid-run is a step
    // whose result is about a different comparison than the one printed.
    "rev",
    // `rdex/tests/clr_fixture/src/*.cs` (wave 6 task 12): the managed
    // fixture and the host-reader helper, compiled at test time — the
    // fixture's source is the first reference of `clr_metadata_test.rs`, so
    // a source rewritten mid-run is a result about a different fixture.
    // (The C/C++ fixtures' `.c`/`.cpp` are the same kind of input and are not
    // digested yet; named in task 12's report as an open question.)
    "cs",
    // The fuzz targets' committed inputs (task FUZZ): the seeds under
    // `rdex/tests/fuzz_seeds/` and the findings under `rdex/tests/fuzz_regressions/`
    // — a `clr_metadata` metadata root (`.root`) or a `pointer_tables` input
    // (`.bin`) — which `tests/fuzz_regressions.rs` and the host oracle's
    // batch leg read at run time. A regression rewritten mid-run is a gate
    // result about a different finding.
    "root", "bin",
    // `vendor/msvc-demangler/tests/llvm-cases/*.test`, which `test_llvm.rs`
    // includes, and each vendored crate's `rdex.patch`, which xtask's
    // vendor test holds the crate's source to (task FUZZ fix round 1).
    "test", "patch",
    // The vendored crates' real-name corpora, which
    // `tests/upstream_equivalence.rs` includes (task FUZZ fix round 1).
    "names",
];

/// The inputs that decide the result and sit **outside** [`DIGESTED_ROOTS`], as
/// exact workspace-relative paths.
///
/// A second list rather than a seventh root, because the workspace root holds
/// the whole tree: rooting the walk there would drag in `docs/`, `.git/` and
/// everything a developer parks beside them, and no extension allowlist reaches
/// `.githooks/pre-push` — which has no extension at all — without also reaching
/// whatever else lands next to it. Exact paths instead, so the set is auditable
/// by reading this list.
///
/// * `Cargo.toml`, `Cargo.lock` — which dependency versions were built.
/// * `rust-toolchain.toml` — which compiler produced the result.
/// * `.cargo/config.toml` — under which flags, and the alias this task is run by.
/// * `.githooks/pre-push` — what the hook that runs this gate actually runs.
///
/// A path that is not there is skipped rather than an error: a checkout without
/// the hooks directory is a real thing, and its absence is already visible in
/// the file count printed beside the digest.
const DIGESTED_FILES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    ".githooks/pre-push",
];

/// FNV-1a's offset basis. Not cryptographic and not trying to be — the
/// adversary here is a concurrent edit, not a forger, and `xtask` is
/// dependency-free by design.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

/// One digest of the tree, with enough kept beside it to say what moved.
#[derive(Clone, Debug)]
struct Tree {
    /// FNV-1a over every digested path and its bytes, in sorted order.
    hash: u64,
    /// How many of those files were `.rs`.
    rs: usize,
    /// How many were not: the generated authorities, the manifests, the lock
    /// files, the coverage samples, the toolchain pin, the hook.
    data: usize,
    /// Every digested file, workspace-relative and `/`-separated, with its own
    /// hash. Kept so that "the tree changed" can name a file rather than only
    /// assert the fact. Sorted by path.
    files: Vec<(String, u64)>,
}

impl Tree {
    /// What the pass line and [`tree_attribution`] claim to have covered.
    ///
    /// Both halves rather than one total, because a single number would hide
    /// exactly what this count exists to make visible: the line used to say
    /// `293 .rs files` while digesting precisely the `.rs` files, which was
    /// true, and was also the whole defect. A count that matches the set is the
    /// only kind worth printing.
    fn counted(&self) -> String {
        format!("{} .rs + {} data files", self.rs, self.data)
    }

    /// Whether this is the same tree as `other`.
    ///
    /// The counts are redundant against the hash and are compared anyway: a
    /// walk that silently digested fewer files would otherwise be a hash
    /// mismatch with no hint of which kind of mismatch it was.
    fn same_as(&self, other: &Tree) -> bool {
        self.hash == other.hash && self.rs == other.rs && self.data == other.data
    }

    /// Which files differ between two digests, named.
    ///
    /// "The tree changed across the run" *without a file* is the same defect
    /// one level up: it tells a developer to re-run without telling them what
    /// to settle first, and two waves have already had to reimplement the
    /// digest by hand to find out. Capped, because a `git checkout` mid-run
    /// moves hundreds of files and a message is not a listing.
    fn what_moved(&self, other: &Tree) -> String {
        const NAMED: usize = 6;
        let mut moved: Vec<String> = Vec::new();
        let (mut i, mut j) = (0usize, 0usize);
        loop {
            match (self.files.get(i), other.files.get(j)) {
                (None, None) => break,
                (Some((a, ha)), Some((b, hb))) if a == b => {
                    if ha != hb {
                        moved.push(format!("{a} changed"));
                    }
                    i += 1;
                    j += 1;
                }
                (Some((a, _)), Some((b, _))) if a < b => {
                    moved.push(format!("{a} vanished"));
                    i += 1;
                }
                (Some(_), Some((b, _))) => {
                    moved.push(format!("{b} appeared"));
                    j += 1;
                }
                (Some((a, _)), None) => {
                    moved.push(format!("{a} vanished"));
                    i += 1;
                }
                (None, Some((b, _))) => {
                    moved.push(format!("{b} appeared"));
                    j += 1;
                }
            }
        }
        if moved.is_empty() {
            return "no digested file differs, so the difference is in the walk \
                    itself — a directory appeared or vanished"
                .to_string();
        }
        let total = moved.len();
        if total > NAMED {
            moved.truncate(NAMED);
            format!("{} and {} more", moved.join(", "), total - NAMED)
        } else {
            moved.join(", ")
        }
    }
}

/// A content digest of every input under [`DIGESTED_ROOTS`] whose extension is
/// in [`DIGESTED_EXTENSIONS`], plus [`DIGESTED_FILES`].
///
/// Paths are fed to the hash in their **workspace-relative** spelling, so two
/// worktrees of the same commit digest the same and a digest quoted in one
/// place can be compared against one quoted in another.
fn tree_digest(workspace: &Path) -> Result<Tree, String> {
    let mut paths = Vec::new();
    for root in DIGESTED_ROOTS {
        collect_inputs(&workspace.join(root), &mut paths)?;
    }
    for rel in DIGESTED_FILES {
        let path = rel
            .split('/')
            .fold(workspace.to_path_buf(), |path, part| path.join(part));
        if path.is_file() {
            paths.push(path);
        }
    }

    let mut named: Vec<(String, PathBuf)> = paths
        .into_iter()
        .map(|path| (workspace_relative(workspace, &path), path))
        .collect();
    named.sort();
    named.dedup();

    let mut hash = FNV_OFFSET;
    let mut files = Vec::with_capacity(named.len());
    let (mut rs, mut data) = (0usize, 0usize);
    for (rel, path) in &named {
        let bytes =
            std::fs::read(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
        hash = fnv1a(hash, rel.as_bytes());
        hash = fnv1a(hash, &bytes);
        if rel.ends_with(".rs") {
            rs += 1;
        } else {
            data += 1;
        }
        files.push((
            rel.clone(),
            fnv1a(fnv1a(FNV_OFFSET, rel.as_bytes()), &bytes),
        ));
    }
    Ok(Tree {
        hash,
        rs,
        data,
        files,
    })
}

/// A path under the workspace, spelled the same on every platform.
fn workspace_relative(workspace: &Path, path: &Path) -> String {
    path.strip_prefix(workspace)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn collect_inputs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // A crate directory that is not there is a workspace layout change, and
        // the caller's file count is what makes that visible rather than this
        // silently digesting less.
        Err(_) => return Ok(()),
    };
    for entry in entries {
        let path = entry
            .map_err(|e| format!("could not walk {}: {e}", dir.display()))?
            .path();
        if path.is_dir() {
            // `target/` is build output, not the tree the result is about —
            // excluded **by directory name during the walk**, and it has to
            // stay that way now that `toml` and `lock` are digested: a
            // `Cargo.lock` under build output would otherwise enter the digest
            // and the gate would stop being able to tell a settled tree from a
            // busy one.
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_inputs(&path, out)?;
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| DIGESTED_EXTENSIONS.contains(&e))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Whether this exit code is one *Windows* produced for the process rather than
/// one the process chose for itself — in which case nothing ran, and the step
/// measured nothing.
///
/// Exact rather than a guess: every `NTSTATUS` failure has its top two bits set,
/// so the range `0xC000_0000..=0xFFFF_FFFF` cannot collide with a cargo or
/// libtest exit code, which are small positive integers.
///
/// **This is the failure this project has actually been bitten by.** With the
/// temp drive nearly full, Windows could not start a process at all: a mutation
/// run scored 192 of its 197 mutants `unviable` and reported `caught=3 missed=0`,
/// passing every check it had. Nothing was measured, and it looked nothing like
/// a failure. A gate that prints `exited with -1073741502` invites the same
/// reading, so it says which condition this is instead.
fn os_refused_to_start_it(code: i32) -> Option<&'static str> {
    match code as u32 {
        0xC000_0142 => Some(
            "STATUS_DLL_INIT_FAILED — Windows could not initialise the process. \
             The usual cause here is a nearly-full drive behind TMP/TEMP",
        ),
        0xC000_0135 => Some("STATUS_DLL_NOT_FOUND — a DLL the process needs is missing"),
        0xC000_0017 => Some("STATUS_NO_MEMORY — the process could not be given memory"),
        other if other >= 0xC000_0000 => Some(
            "an NTSTATUS failure — the OS terminated the process rather than the process exiting",
        ),
        _ => None,
    }
}

fn exit_code_byte(code: i32) -> u8 {
    match u8::try_from(code) {
        Ok(0) => 1,
        Ok(byte) => byte,
        Err(_) => 1,
    }
}

// ---------------------------------------------------------------------------
// `cargo xtask bench` — the machine behind `remu64/benches/perf.recorded`
// ---------------------------------------------------------------------------

/// Where the performance record lives, from the workspace root.
const PERF_RECORD_PATH: &str = "remu64/benches/perf.recorded";

/// The tree the performance record is a record *of*: the engine's own sources.
///
/// `remu64/src` and nothing else. The harness under `remu64/benches` compiles
/// into the same binary and moves the `absolute:` lines when it is edited — the
/// record's preamble has a whole section on that — but the harness moving is
/// the *instrument* moving, and the record is re-taken as a set by whoever
/// edits it, because they are already holding the file. What goes unnoticed is
/// the engine moving, which is what this names.
const ENGINE_SOURCE_ROOT: &str = "remu64/src";

/// FNV-1a over every `.rs` file under [`ENGINE_SOURCE_ROOT`], with blank and
/// comment-only lines dropped and each remaining line trimmed.
///
/// # Why this exists
///
/// `cargo xtask bench` is deliberately not a gate step: it wants an idle host,
/// and a gate step that is wrong when the machine is busy is worse than no
/// step. The cost of that decision was paid in full by task 111. `bb11e4a`
/// wrote the record; `a924d90` changed five files under `remu64/src` and moved
/// two of the four gated ratios by 7.7% and 3.6%; **nothing in this workspace
/// noticed for four commits**, because the only instrument that could was the
/// one nothing runs automatically. This digest is the cheap half of that
/// instrument: it cannot say whether a number moved, and it can say that the
/// record is describing an engine that is no longer here.
///
/// # Why the comments come out, and what that costs
///
/// This repository writes more prose in its sources than code. Two of
/// `a924d90`'s five files were *entirely* doc comment, and a digest that fired
/// on those would demand half an hour of measurement on an idle host for an
/// edit that cannot move a nanosecond — and a check that cries wolf is a check
/// that gets blessed without being read.
///
/// The filter is line-based: a line whose trimmed text begins with `//` is
/// dropped, and so is a blank one. **A line inside a multi-line string literal
/// that happens to begin with `//` is dropped too**, so an edit confined to
/// such a line would not be seen. That is a missed detection and never a false
/// alarm, and it is the shape of mistake this project prefers in a check whose
/// failure costs somebody an idle machine. Trimming has the same character: it
/// makes the digest blind to a re-indentation, which `rustfmt` does and which
/// changes no instruction.
///
/// Not cryptographic, for the reason [`FNV_OFFSET`] gives: the adversary is a
/// forgotten measurement, not a forger.
fn engine_digest(workspace: &Path) -> Result<(u64, usize), String> {
    let mut paths = Vec::new();
    collect_inputs(&workspace.join(ENGINE_SOURCE_ROOT), &mut paths)?;
    paths.retain(|path| path.extension().and_then(|e| e.to_str()) == Some("rs"));
    paths.sort();

    let mut hash = FNV_OFFSET;
    for path in &paths {
        hash = fnv1a(hash, workspace_relative(workspace, path).as_bytes());
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            hash = fnv1a(hash, line.as_bytes());
            hash = fnv1a(hash, b"\n");
        }
    }
    Ok((hash, paths.len()))
}

/// The `engine-digest:` line a record describing the tree as it stands would
/// carry, ready to paste.
///
/// A fix-it message that names a value nobody can compute is a fix-it message
/// that names a method you cannot reach, which this project has shipped before.
/// So the line is printed by the check that fails and by the command that
/// re-takes the record, and both print the same function's output.
fn engine_digest_line(workspace: &Path) -> Result<String, String> {
    let (hash, files) = engine_digest(workspace)?;
    Ok(format!("engine-digest: {hash:016x} {files}"))
}

/// The fixed part of the `cargo bench` invocation.
///
/// Pure data for the same reason [`GATE`] and [`MUTANTS`] are: what this task
/// actually runs is decided here and asserted on in the tests, rather than
/// assembled inline where the only way to check it is to spend the measurement.
///
/// It is deliberately *not* a [`GATE`] step — see `bench_is_not_a_gate_step`.
const BENCH: &[&str] = &["bench", "-p", "remu64", "--bench", "ratios", "--"];

/// The build, run to completion **before** the measurement rather than as part
/// of it.
///
/// `cargo bench` compiles and then runs, and the compile lands inside the
/// window the run is timed in: the first passes are taken while the linker is
/// still flushing and Windows is still scanning the new executable. Measured
/// here — one `cargo xtask bench` immediately after an edit to `engine.rs` —
/// that put the per-pass spread at 145% to 215% and the run was refused by the
/// idle-machine check below, which is the check working but is not a result.
/// Building first costs nothing when nothing changed and makes the difference
/// between a measurement and a rerun when something did.
const BENCH_BUILD: &[&str] = &["bench", "-p", "remu64", "--bench", "ratios", "--no-run"];

/// The version tag `benches/ratios.rs` prints on its first line.
///
/// Checked rather than skipped: a stream from an older or newer harness would
/// otherwise be parsed as if it were this one, and the numbers would compare
/// against a record of a different protocol.
const BENCH_STREAM_VERSION: &str = "remu64-bench 1";

/// How close to a workload's fastest pass a pass has to be to count as having
/// reproduced it.
const REPRODUCED_WITHIN: f64 = 1.05;

/// One gated ratio: a weighted sum of workloads over one workload.
///
/// Everything gated here is dimensionless, and the record's preamble is the
/// argument for why. The short version: nine runs of the same binary in the
/// same hour put the `hot_loop` workload's absolute cost across a 20% span, so
/// a nanosecond figure cannot be a ratchet on this host — but two workloads
/// measured a second apart in the same pass share whatever the host was doing
/// to the clock, so their ratio can be.
struct Ratio {
    /// The name the record spells.
    name: &'static str,
    /// What the number means, printed when it fails so the message says why the
    /// disagreement matters and not only that there is one.
    means: &'static str,
    /// Workloads summed into the numerator, each with its weight.
    terms: &'static [(&'static str, f64)],
    /// The workload in the denominator.
    over: &'static str,
}

/// The ratios, and the whole list of them.
///
/// A test below pins that every workload named here appears in the record's
/// `absolute:` lines, and `run_bench` checks at runtime that the live stream
/// carries every workload these need — so a ratio referring to a workload the
/// bench no longer emits fails loudly instead of quietly not being computed.
const BENCH_RATIOS: &[Ratio] = &[
    Ratio {
        name: "decode_share",
        means: "the fraction of an instruction that is decode — the ceiling on \
                what a decode cache can return from the decoder itself",
        terms: &[("decode", 1.0)],
        over: "hot_loop",
    },
    Ratio {
        name: "straight_vs_hot",
        means: "a 1025-address loop against a 3-address loop. At 0.99 the cost \
                of an instruction does not depend on whether its address \
                repeats, which is the fact a decode cache exists to change",
        terms: &[("straight_line", 1.0)],
        over: "hot_loop",
    },
    Ratio {
        name: "cold_vs_hot",
        means: "the same claim against a workload with no address reuse at all",
        terms: &[("cold_line", 1.0)],
        over: "hot_loop",
    },
    Ratio {
        name: "modelled_share",
        means: "decode + fetch + the instruction-byte buffer + two permission \
                checks, over the whole instruction: how much of an interpreted \
                instruction the decode path accounts for",
        terms: &[
            ("decode", 1.0),
            ("fetch", 1.0),
            ("inst_bytes_buf", 1.0),
            ("exec_check", 2.0),
        ],
        over: "hot_loop",
    },
];

/// What one invocation of the harness produced.
enum BenchRun {
    /// A believed measurement: it parsed, and every workload reproduced its own
    /// fastest pass often enough.
    Measured(Vec<Measured>),
    /// The numbers exist and are about some other program. The payload is
    /// `(workload, reproductions seen, reproductions needed)`.
    Refused(Vec<(String, usize, usize)>),
    /// There is no measurement at all: cargo failed, or the stream did not
    /// parse. `(headline, detail)`.
    Broken(String, String),
}

/// One workload's samples, as the bench emitted them.
#[derive(Debug)]
struct Measured {
    name: String,
    samples: Vec<f64>,
}

impl Measured {
    /// The estimator: the fastest pass.
    ///
    /// Interference only ever adds time, so the minimum is the best available
    /// estimate of the undisturbed cost. Measured over nine runs, this halves
    /// to quarters the run-to-run spread of every ratio compared with taking
    /// each workload's median; the record's preamble has the figures.
    fn best(&self) -> f64 {
        self.samples.iter().copied().fold(f64::INFINITY, f64::min)
    }

    /// How many passes landed within [`REPRODUCED_WITHIN`] of the fastest one.
    fn reproductions(&self) -> usize {
        let bar = self.best() * REPRODUCED_WITHIN;
        self.samples.iter().filter(|s| **s <= bar).count()
    }
}

/// The performance record, parsed.
#[derive(Debug, Default)]
struct PerfRecord {
    host: Option<String>,
    measured: Option<String>,
    /// [`engine_digest`] as it stood when the figures below were taken, and how
    /// many files went into it.
    engine_digest: Option<(u64, usize)>,
    absolutes: Vec<(String, f64)>,
    ratios: Vec<(String, f64, f64)>,
}

impl PerfRecord {
    fn absolute(&self, name: &str) -> Option<f64> {
        self.absolutes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| *v)
    }

    fn ratio(&self, name: &str) -> Option<(f64, f64)> {
        self.ratios
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, v, t)| (*v, *t))
    }
}

/// Read `perf.recorded`.
///
/// Refuses anything that would let the file come to say something it has not
/// measured: a duplicate workload or ratio (two values, and whichever is read
/// first wins silently), a tolerance that is not a percentage, a missing
/// `host:` or `measured:` line — a record that does not say what it is a record
/// of is a number with no provenance — and an unknown key, which is a typo that
/// would otherwise be ignored along with whatever it was carrying.
fn parse_perf_record(text: &str) -> Result<PerfRecord, String> {
    let mut record = PerfRecord::default();

    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(format!("line {line_no}: no `key: value` on `{line}`"));
        };
        let (key, value) = (key.trim(), value.trim());

        match key {
            "host" => record.host = Some(value.to_string()),
            "measured" => record.measured = Some(value.to_string()),
            "engine-digest" => {
                let mut parts = value.split_whitespace();
                let (Some(hex), Some(count), None) = (parts.next(), parts.next(), parts.next())
                else {
                    return Err(format!(
                        "line {line_no}: `engine-digest:` takes `<16 hex digits> <file count>`, got `{value}`"
                    ));
                };
                let hash = u64::from_str_radix(hex, 16)
                    .map_err(|_| format!("line {line_no}: `{hex}` is not 16 hex digits"))?;
                let files: usize = count
                    .parse()
                    .map_err(|_| format!("line {line_no}: `{count}` is not a file count"))?;
                if record.engine_digest.is_some() {
                    return Err(format!(
                        "line {line_no}: there is already an `engine-digest:`"
                    ));
                }
                record.engine_digest = Some((hash, files));
            }
            // Free text tied to the entry above it, for a human. The parser
            // carries it no further on purpose: a `note:` is an argument, and
            // an argument is read, not enforced.
            "note" => {}
            "absolute" => {
                let mut parts = value.split_whitespace();
                let (Some(name), Some(ns), None) = (parts.next(), parts.next(), parts.next())
                else {
                    return Err(format!(
                        "line {line_no}: `absolute:` takes `<workload> <ns>`, got `{value}`"
                    ));
                };
                let ns: f64 = ns
                    .parse()
                    .map_err(|_| format!("line {line_no}: `{ns}` is not a number"))?;
                if record.absolute(name).is_some() {
                    return Err(format!(
                        "line {line_no}: `{name}` already has an `absolute:`"
                    ));
                }
                record.absolutes.push((name.to_string(), ns));
            }
            "ratio" => {
                let mut parts = value.split_whitespace();
                let (Some(name), Some(mid), Some(pm), Some(tol), None) = (
                    parts.next(),
                    parts.next(),
                    parts.next(),
                    parts.next(),
                    parts.next(),
                ) else {
                    return Err(format!(
                        "line {line_no}: `ratio:` takes `<name> <value> +/- <pct>%`, got `{value}`"
                    ));
                };
                if pm != "+/-" {
                    return Err(format!("line {line_no}: expected `+/-`, got `{pm}`"));
                }
                let mid: f64 = mid
                    .parse()
                    .map_err(|_| format!("line {line_no}: `{mid}` is not a number"))?;
                let Some(digits) = tol.strip_suffix('%') else {
                    return Err(format!(
                        "line {line_no}: the tolerance `{tol}` must end in `%`. A bare \
                         number here would read as an absolute band on a dimensionless \
                         quantity, which is a different and much tighter claim."
                    ));
                };
                let tol: f64 = digits
                    .parse()
                    .map_err(|_| format!("line {line_no}: `{digits}` is not a number"))?;
                if record.ratio(name).is_some() {
                    return Err(format!("line {line_no}: `{name}` already has a `ratio:`"));
                }
                record.ratios.push((name.to_string(), mid, tol));
            }
            other => {
                return Err(format!(
                    "line {line_no}: unknown key `{other}`. Known keys are `host`, \
                     `measured`, `engine-digest`, `absolute`, `ratio` and `note`."
                ));
            }
        }
    }

    if record.host.is_none() {
        return Err(
            "no `host:` line — a performance record with no host is a number \
                    with no provenance"
                .to_string(),
        );
    }
    if record.measured.is_none() {
        return Err("no `measured:` line".to_string());
    }
    if record.engine_digest.is_none() {
        return Err(
            "no `engine-digest:` line — without one, nothing in this workspace \
             can tell a record of the engine that is checked in from a record \
             of an engine two waves ago. See `engine_digest`."
                .to_string(),
        );
    }
    Ok(record)
}

/// Read the bench's machine-readable stdout.
fn parse_bench_stream(text: &str) -> Result<Vec<Measured>, String> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    match lines.next() {
        Some(first) if first == BENCH_STREAM_VERSION => {}
        Some(other) => {
            return Err(format!(
                "the bench printed `{other}` where `{BENCH_STREAM_VERSION}` was expected. \
                 The harness and this command have to agree on the protocol; comparing a \
                 stream from a different one against the record would compare two \
                 different measurements."
            ));
        }
        None => return Err("the bench printed nothing at all".to_string()),
    }

    let mut measured: Vec<Measured> = Vec::new();
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            return Err(format!("no `key: value` on `{line}`"));
        };
        match key.trim() {
            // Echoed for the report and not otherwise used: the pass count is
            // visible in the sample counts themselves.
            "protocol" => {}
            "workload" => {
                let mut name = None;
                let mut samples = None;
                for field in value.split_whitespace() {
                    match field.split_once('=') {
                        None => name = Some(field.to_string()),
                        Some(("samples", list)) => {
                            let mut parsed = Vec::new();
                            for one in list.split(',') {
                                parsed.push(
                                    one.parse::<f64>()
                                        .map_err(|_| format!("`{one}` is not a number"))?,
                                );
                            }
                            samples = Some(parsed);
                        }
                        Some(_) => {}
                    }
                }
                let (Some(name), Some(samples)) = (name, samples) else {
                    return Err(format!("incomplete `workload:` line `{line}`"));
                };
                if samples.is_empty() {
                    return Err(format!("`{name}` reported no samples"));
                }
                if measured.iter().any(|m| m.name == name) {
                    return Err(format!("`{name}` appears twice in one run"));
                }
                measured.push(Measured { name, samples });
            }
            other => return Err(format!("unknown key `{other}` in the bench stream")),
        }
    }

    if measured.is_empty() {
        return Err(
            "the bench emitted no workloads, so it measured NOTHING. It is \
                    refused rather than reported, because a run with no workloads \
                    has no ratio outside its tolerance and would otherwise print `ok`."
                .to_string(),
        );
    }
    Ok(measured)
}

/// The ratios that moved in **both** of two measurements.
///
/// This is the whole content of the confirmation below, so it is a function
/// with a test rather than an `if` in the middle of a command: a ratio that
/// moved once and not again is a transient, and a ratio that moved twice is a
/// claim about the code.
fn moved_in_both(first: &[String], second: &[String]) -> Vec<String> {
    first
        .iter()
        .filter(|name| second.iter().any(|other| other == *name))
        .cloned()
        .collect()
}

/// The minimum number of passes that must have reproduced a workload's fastest
/// one for the run to be believed.
///
/// A third of them, floored at two. Over the nine runs that set the record's
/// tolerances this count was 4 to 8 on the eight runs whose absolute figures
/// agreed with each other, and 2 on the one run whose `hot_loop` came out 18%
/// high. The threshold sits between what was measured on an idle machine and
/// what was measured on a busy one.
fn reproductions_required(passes: usize) -> usize {
    (passes / 3).max(2)
}

/// Workloads whose fastest pass was not reproduced often enough to believe.
fn runs_taken_on_a_busy_machine(measured: &[Measured]) -> Vec<(String, usize, usize)> {
    measured
        .iter()
        .filter_map(|m| {
            let need = reproductions_required(m.samples.len());
            let got = m.reproductions();
            (got < need).then(|| (m.name.clone(), got, need))
        })
        .collect()
}

/// Compute one ratio from a run, or say which workload it needed and did not
/// get.
fn compute_ratio(ratio: &Ratio, measured: &[Measured]) -> Result<f64, String> {
    let best = |name: &str| {
        measured
            .iter()
            .find(|m| m.name == name)
            .map(Measured::best)
            .ok_or_else(|| {
                format!(
                    "`{}` needs the workload `{name}`, and this run did not emit it",
                    ratio.name
                )
            })
    };
    let mut numerator = 0.0;
    for (name, weight) in ratio.terms {
        numerator += weight * best(name)?;
    }
    Ok(numerator / best(ratio.over)?)
}

/// Run the harness once and decide whether what came back is a measurement.
///
/// stdout is captured because it *is* the measurement; stderr is printed
/// through so the person watching still sees the bench's own table as it fills
/// in.
fn take_one_measurement(cargo: &str, cargo_args: &[String]) -> BenchRun {
    let output = match Command::new(cargo).args(cargo_args).output() {
        Ok(output) => output,
        Err(err) => {
            return BenchRun::Broken(
                "BENCH FAILED — the measurement never ran".to_string(),
                format!("could not launch `{cargo}`: {err}"),
            );
        }
    };
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        if let Some(why) = os_refused_to_start_it(code) {
            return BenchRun::Broken(
                "BENCH FAILED — the measurement never ran".to_string(),
                format!("cargo exited with {code:#x}: {why}"),
            );
        }
        return BenchRun::Broken(
            "BENCH FAILED — cargo did not finish".to_string(),
            format!("`cargo {}` exited with {code}", cargo_args.join(" ")),
        );
    }

    let measured = match parse_bench_stream(&String::from_utf8_lossy(&output.stdout)) {
        Ok(measured) => measured,
        Err(why) => {
            return BenchRun::Broken("BENCH FAILED — the run cannot be read".to_string(), why);
        }
    };

    let busy = runs_taken_on_a_busy_machine(&measured);
    if busy.is_empty() {
        BenchRun::Measured(measured)
    } else {
        BenchRun::Refused(busy)
    }
}

/// The message a refused run prints, shared by the first measurement and the
/// confirmation.
fn refusal_detail(busy: &[(String, usize, usize)]) -> String {
    let mut detail = String::from(
        "This run is REFUSED rather than compared. For each workload below, the \
         fastest pass was not reproduced by enough of the others, which is what a \
         machine that was doing something else looks like from in here — the \
         numbers parse, they add up, and they are about the other program.\n",
    );
    for (name, got, need) in busy {
        detail.push_str(&format!(
            "\n  {name}: {got} of the passes landed within 5% of the fastest, {need} needed"
        ));
    }
    detail.push_str(
        "\n\nRun it again on an idle machine. Nothing about remu64 has been \
         measured here.",
    );
    detail
}

/// `cargo xtask bench [--quick]`.
fn run_bench(args: &[String]) -> ExitCode {
    let mut forwarded: Vec<String> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--quick" => forwarded.push(arg.clone()),
            other => {
                eprintln!("xtask: `bench` does not take `{other}`");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    let path = PERF_RECORD_PATH
        .split('/')
        .fold(workspace_root(), |acc, part| acc.join(part));
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("xtask: cannot read {}: {err}", path.display());
            return ExitCode::from(1);
        }
    };
    let record = match parse_perf_record(&text) {
        Ok(record) => record,
        Err(why) => {
            eprintln!("xtask: {} is malformed: {why}", path.display());
            return ExitCode::from(1);
        }
    };

    let cargo = cargo_bin();

    eprintln!("$ cargo {}", BENCH_BUILD.join(" "));
    match Command::new(&cargo).args(BENCH_BUILD).status() {
        Ok(status) if status.success() => {}
        Ok(status) => {
            let code = status.code().unwrap_or(-1);
            let detail = match os_refused_to_start_it(code) {
                Some(why) => format!("cargo exited with {code:#x}: {why}"),
                None => format!("`cargo {}` exited with {code}", BENCH_BUILD.join(" ")),
            };
            return fail_with("BENCH FAILED — the harness did not build", &detail, 1);
        }
        Err(err) => {
            eprintln!("xtask: could not launch `{cargo}`: {err}");
            return ExitCode::from(1);
        }
    }

    let mut cargo_args: Vec<String> = BENCH.iter().map(|s| s.to_string()).collect();
    cargo_args.extend(forwarded);
    eprintln!("$ cargo {}", cargo_args.join(" "));
    eprintln!(
        "-- this takes about half a minute and wants the machine otherwise idle --\n\
         -- recorded on: {} --",
        record.host.as_deref().unwrap_or("(no host line)")
    );

    // Printed before anything is measured, so it is on screen even for a run
    // the idle check refuses. Whoever is about to move the record needs this
    // line, and computing it costs a few milliseconds of reading `remu64/src`.
    match engine_digest_line(&workspace_root()) {
        Ok(line) => {
            eprintln!("-- {line} --");
            if let (Some((was, was_files)), Ok((now, now_files))) =
                (record.engine_digest, engine_digest(&workspace_root()))
                && (was, was_files) != (now, now_files)
            {
                eprintln!(
                    "-- the record carries {was:016x} {was_files}, so it was taken on a different engine --"
                );
            }
        }
        Err(why) => eprintln!("-- could not digest {ENGINE_SOURCE_ROOT}: {why} --"),
    }

    let started = Instant::now();
    let measured = match take_one_measurement(&cargo, &cargo_args) {
        BenchRun::Measured(measured) => measured,
        BenchRun::Broken(headline, detail) => return fail_with(&headline, &detail, 1),
        BenchRun::Refused(busy) => {
            return fail_with(
                "BENCH REFUSED — the host was not idle",
                &refusal_detail(&busy),
                1,
            );
        }
    };

    // Absolutes: printed against the record and never compared. See the
    // record's preamble for the argument — a failure here would mean "this
    // machine is busier than the machine that took the record", which is not a
    // fact about remu64.
    eprintln!("\nabsolute cost, dated and NOT compared:");
    eprintln!(
        "  {:<16} {:>10} {:>10} {:>9}",
        "workload", "measured", "recorded", "drift"
    );
    let mut unrecorded: Vec<&str> = Vec::new();
    for m in &measured {
        match record.absolute(&m.name) {
            Some(was) => eprintln!(
                "  {:<16} {:>10.2} {:>10.2} {:>8.1}%",
                m.name,
                m.best(),
                was,
                (m.best() - was) / was * 100.0
            ),
            None => {
                unrecorded.push(&m.name);
                eprintln!(
                    "  {:<16} {:>10.2} {:>10} {:>9}",
                    m.name,
                    m.best(),
                    "-",
                    "unrecorded"
                );
            }
        }
    }
    if !unrecorded.is_empty() {
        return fail_with(
            "BENCH FAILED — a workload this run measured is not in the record",
            &format!(
                "{}\n\nEvery workload the bench emits must have an `absolute:` line in \
                 {}. A workload added to the harness and left out of the record is a \
                 measurement nobody agreed to, and the next person to read the file \
                 would not know it existed.",
                unrecorded.join(", "),
                PERF_RECORD_PATH
            ),
            1,
        );
    }

    // And the same in the other direction. A recorded workload the harness no
    // longer emits is a figure nothing re-takes sitting in a file whose whole
    // claim is that everything in it is re-takeable — the `not-measured:`
    // failure `mutants.recorded` guards against, one measurement along.
    let vanished: Vec<&str> = record
        .absolutes
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| !measured.iter().any(|m| m.name == *name))
        .collect();
    if !vanished.is_empty() {
        return fail_with(
            "BENCH FAILED — the record names a workload this run did not measure",
            &format!(
                "{}\n\nThe harness no longer emits it, so the figure in {} is one nothing \
                 re-takes. Delete the line, or put the workload back.",
                vanished.join(", "),
                PERF_RECORD_PATH
            ),
            1,
        );
    }

    eprintln!("\ngated ratios:");
    eprintln!(
        "  {:<17} {:>9} {:>9} {:>9} {:>7}",
        "ratio", "measured", "recorded", "band", "verdict"
    );
    let mut failures: Vec<String> = Vec::new();
    let mut moved: Vec<String> = Vec::new();
    for ratio in BENCH_RATIOS {
        let value = match compute_ratio(ratio, &measured) {
            Ok(value) => value,
            Err(why) => {
                failures.push(why);
                continue;
            }
        };
        let Some((was, tol)) = record.ratio(ratio.name) else {
            failures.push(format!(
                "`{}` is a ratio this command computes and {PERF_RECORD_PATH} does not \
                 record. A gate with no recorded expectation is not a gate.",
                ratio.name
            ));
            continue;
        };
        let drift = (value - was) / was * 100.0;
        let inside = drift.abs() <= tol;
        eprintln!(
            "  {:<17} {:>9.4} {:>9.4} {:>8.0}% {:>7}",
            ratio.name,
            value,
            was,
            tol,
            if inside { "ok" } else { "MOVED" }
        );
        if !inside {
            moved.push(ratio.name.to_string());
            failures.push(format!(
                "{}: measured {value:.4}, recorded {was:.4} +/- {tol:.0}% ({drift:+.1}%)\n    \
                 what it means: {}\n    If this is a deliberate change, re-take the record \
                 with the run that made it — nine runs, idle machine — rather than widening \
                 the band.",
                ratio.name, ratio.means
            ));
        }
    }

    // A ratio in the record that this command does not compute is the same
    // failure the other way round: the file would go on asserting something
    // nothing re-takes, which is the definition of a diary.
    for (name, _, _) in &record.ratios {
        if !BENCH_RATIOS.iter().any(|r| r.name == *name) {
            failures.push(format!(
                "`{name}` is recorded in {PERF_RECORD_PATH} and nothing computes it, so \
                 no run can ever disagree with it. Delete the line or add the ratio."
            ));
        }
    }

    // A ratio outside its band is measured a second time before it is believed,
    // and the argument is the same one the record makes for everything else in
    // it: **a transient is not reproduced and a regression is.** The alternative
    // on this host was measured rather than guessed. Over 47 believed runs of
    // the code this was written against, `modelled_share` landed outside its 4%
    // band three times, and every one of those three had `decode`, `fetch`,
    // `inst_bytes_buf` and `exec_check` at their ordinary costs while the three
    // engine workloads came out 5-11% slow together, with a per-pass spread
    // under 3.5% — a machine that was busy for the whole run, which the
    // idle check above cannot see because it asks whether each workload
    // reproduced its *own* fastest pass. A confirmation run costs ~18 s and only
    // when something already looks wrong; a gate that cries wolf one run in
    // sixteen costs the whole ratchet, which is the failure this file exists to
    // prevent.
    //
    // What it does NOT do is soften a real regression: a slower engine is slower
    // in the second measurement too, which is exactly what `moved_in_both`
    // checks and what the `bench` entry in `benches/perf.recorded` records
    // having been verified with an injected `spin_loop`.
    if !failures.is_empty() {
        eprintln!(
            "\n{} outside its band. Measuring again — a transient is not reproduced \
             and a regression is.",
            if moved.len() == 1 {
                format!("`{}` is", moved[0])
            } else {
                format!("{} ratios are", moved.len())
            }
        );
        let confirmation = match take_one_measurement(&cargo, &cargo_args) {
            BenchRun::Measured(confirmation) => confirmation,
            BenchRun::Broken(headline, detail) => {
                return fail_with(
                    &format!("{headline} (during the confirmation run)"),
                    &format!(
                        "{detail}\n\nThe first measurement put these outside their \
                         bands:\n\n{}",
                        failures.join("\n\n")
                    ),
                    1,
                );
            }
            BenchRun::Refused(busy) => {
                return fail_with(
                    "BENCH INCONCLUSIVE — the confirmation run was refused",
                    &format!(
                        "{}\n\nThe first measurement put these outside their bands, and \
                         nothing here says whether that was real:\n\n{}\n\nRun it again \
                         on an idle machine.",
                        refusal_detail(&busy),
                        failures.join("\n\n")
                    ),
                    1,
                );
            }
        };

        let mut moved_again: Vec<String> = Vec::new();
        eprintln!("\nconfirmation:");
        eprintln!(
            "  {:<17} {:>9} {:>9} {:>9} {:>7}",
            "ratio", "measured", "recorded", "band", "verdict"
        );
        for ratio in BENCH_RATIOS {
            let (Ok(value), Some((was, tol))) = (
                compute_ratio(ratio, &confirmation),
                record.ratio(ratio.name),
            ) else {
                continue;
            };
            let inside = ((value - was) / was * 100.0).abs() <= tol;
            if !inside {
                moved_again.push(ratio.name.to_string());
            }
            eprintln!(
                "  {:<17} {:>9.4} {:>9.4} {:>8.0}% {:>7}",
                ratio.name,
                value,
                was,
                tol,
                if inside { "ok" } else { "MOVED" }
            );
        }

        let confirmed = moved_in_both(&moved, &moved_again);
        if confirmed.is_empty() {
            eprintln!(
                "\nnot reproduced — {} moved once and not again, so this run is a \
                 transient rather than a regression. Nothing failed; if you were \
                 expecting a change, take the record with the run that made it.",
                moved.join(", ")
            );
        } else {
            let confirmed_failures: Vec<&String> = failures
                .iter()
                .filter(|f| confirmed.iter().any(|name| f.starts_with(name.as_str())))
                .collect();
            let detail = if confirmed_failures.is_empty() {
                failures.join("\n\n")
            } else {
                confirmed_failures
                    .iter()
                    .map(|f| f.as_str())
                    .collect::<Vec<_>>()
                    .join("\n\n")
            };
            return fail_with(
                "BENCH FAILED — a recorded ratio moved, in two measurements",
                &format!(
                    "{detail}\n\nThese moved in the confirmation run as well, so it is \
                     not the host: {}",
                    confirmed.join(", ")
                ),
                1,
            );
        }
    }

    eprintln!(
        "\nok — {} ratios inside their recorded bands, in {:.1}s",
        BENCH_RATIOS.len(),
        started.elapsed().as_secs_f64()
    );
    eprintln!(
        "record: {} ({})",
        PERF_RECORD_PATH,
        record.measured.as_deref().unwrap_or("(no measured line)")
    );
    ExitCode::SUCCESS
}

fn usage() {
    eprintln!(
        "usage: cargo xtask <task> [args...]\n\
         \n\
         tasks:\n\
         \x20 gate      fmt --check, clippy -D warnings, then the suite with \
         REMU64_REQUIRE_AVX=1;\n\
         \x20           stops at the first failure and exits non-zero\n\
         \x20 coverage  measure instruction coverage against real shipped binaries.\n\
         \x20           With no arguments, runs the checked-in reference sample in\n\
         \x20           remu64-coverage/samples/; further arguments are forwarded:\n\
         \x20             cargo xtask coverage C:/Windows/System32/ntdll.dll\n\
         \x20             cargo xtask coverage @some/other.list\n\
         \x20           Deliberately NOT part of `gate`: it reads ~100 files from\n\
         \x20           outside the repository that exist only on a Windows host,\n\
         \x20           so it is a command someone runs, not a cost every push pays.\n\
         \x20 funcpeval measure rdex's function-start precision and recall against a\n\
         \x20           corpus whose ground truth came from PDBs. Precision and recall\n\
         \x20           are separate numbers and coverage-per-mille is recall, not\n\
         \x20           precision. Arguments are forwarded:\n\
         \x20             cargo xtask funcpeval --corpus D:/funcpeval\n\
         \x20             cargo xtask funcpeval --corpus D:/funcpeval --only x86-64\n\
         \x20           Deliberately NOT part of `gate`: the corpus is gigabytes of\n\
         \x20           binaries that are not in this repository, one half of it is\n\
         \x20           malware, and the record it produces is dated rather than\n\
         \x20           compared. See rdex/tests/funcpeval.recorded.\n\
         \x20 mutants   run cargo-mutants over the written-down scope and check the\n\
         \x20           result against remu64/tests/mutants.recorded. A survivor the\n\
         \x20           record does not name fails the command, naming it.\n\
         \x20             cargo xtask mutants              every file in the scope\n\
         \x20             cargo xtask mutants evex         one file, by slug or path\n\
         \x20             cargo xtask mutants --recheck    re-compare the last run's\n\
         \x20                                              output without re-running it\n\
         \x20           A file the record accounts for with a `not-measured:` line\n\
         \x20           can be named too: a full run of it is how a sweep is started,\n\
         \x20           and --recheck of it answers with the recorded reason it has\n\
         \x20           not been measured instead of erroring.\n\
         \x20             cargo xtask mutants control_flow   start its sweep\n\
         \x20             cargo xtask mutants --recheck engine.rs\n\
         \x20           Deliberately NOT part of `gate`: one mutant costs a rebuild\n\
         \x20           plus the whole suite, so a full run is tens of minutes to\n\
         \x20           hours. It is a periodic step with its scope written down.\n\
         \x20 bench     measure the interpreter's per-instruction cost and check the\n\
         \x20           dimensionless ratios against remu64/benches/perf.recorded.\n\
         \x20           A ratio outside its recorded band is measured a second\n\
         \x20           time, and fails only if it moves again: a transient is not\n\
         \x20           reproduced and a regression is.\n\
         \x20             cargo xtask bench            nine passes, ~20 s\n\
         \x20             cargo xtask bench --quick    three passes; a smoke test of\n\
         \x20                                          the harness, not a result\n\
         \x20           Deliberately NOT part of `gate`: it wants the machine idle\n\
         \x20           and its result is a number, not a pass/fail about the tree.\n\
         \x20           For exploring a change by hand, criterion is next door:\n\
         \x20             cargo bench -p remu64 --bench engine\n\
         \x20 fuzz      run one of rdex's fuzz targets (rdex/fuzz/, cargo-fuzz on\n\
         \x20           nightly) for a stated time, 4 workers unless --jobs says\n\
         \x20           otherwise:\n\
         \x20             cargo xtask fuzz clr_metadata --time 3600\n\
         \x20             cargo xtask fuzz pointer_tables --time 3600 --jobs 2\n\
         \x20           The corpus and the findings stay under target/fuzz/<target>/.\n\
         \x20           A finding is committed under rdex/tests/fuzz_regressions/.\n\
         \x20           Deliberately NOT part of `gate`: fuzzing is open-ended. The\n\
         \x20           gate replays the committed findings (tests/fuzz_regressions.rs).\n\
         \n\
         The pre-push hook in .githooks/ runs `cargo xtask gate`. Enable it with:\n\
         \x20 git config core.hooksPath .githooks"
    );
}

fn fail_with(banner: &str, detail: &str, code: u8) -> ExitCode {
    eprintln!("\n=============================================================");
    eprintln!("{banner}");
    eprintln!("{detail}");
    eprintln!("=============================================================");
    ExitCode::from(code)
}

/// Which tree a *failing* step was about.
///
/// The pass line has carried a digest since the gate learned to say which tree
/// it measured, but a failing step returns through [`fail`] before one is ever
/// computed, so a red gate named no tree at all. That is the wrong way round:
/// the green run is the one whose provenance is rarely disputed, and the red
/// one is what gets argued over, re-run elsewhere, and blamed on a stale
/// checkout. Two waves hit this on the same night and both had to reimplement
/// [`tree_digest`] by hand to have a digest to quote.
///
/// Claims exactly what the pass line claims and nothing more: *which* tree this
/// result is about, not that cargo read it. Cargo compares mtimes, not
/// contents.
fn tree_attribution(workspace: &Path, before: Option<&Tree>) -> String {
    match (before, tree_digest(workspace)) {
        (Some(was), Ok(now)) if was.same_as(&now) => {
            let (hash, counted) = (was.hash, was.counted());
            format!(
                "

This result is about tree {hash:016x} ({counted}, unchanged across the run)."
            )
        }
        (Some(was), Ok(now)) => {
            let before_line = format!(
                "{} digesting {:016x} before the first step",
                was.counted(),
                was.hash
            );
            let after_line = format!(
                "{} digesting {:016x} at this failure",
                now.counted(),
                now.hash
            );
            let what = was.what_moved(&now);
            let advice = "This result is about neither; re-run on a tree nothing is editing.";
            format!(
                "

The tree changed while the gate ran: {before_line}, {after_line}.
What moved: {what}. {advice}"
            )
        }
        (None, Ok(now)) => {
            let head = "The tree could not be digested before the first step, so there is nothing";
            let (hash, counted) = (now.hash, now.counted());
            format!(
                "

{head} to compare against; it digests {hash:016x} ({counted}) now."
            )
        }
        (_, Err(why)) => {
            format!(
                "

The tree could not be digested at this failure ({why}); it names none."
            )
        }
    }
}

fn fail(step: &str, detail: &str, code: u8) -> ExitCode {
    fail_with(&format!("GATE FAILED at step `{step}`"), detail, code)
}

/// The `cargo` to shell out to.
///
/// `CARGO` is set by cargo itself when it launches this binary through the
/// alias, and points at the exact toolchain's cargo. Using it keeps the inner
/// commands on the same toolchain as the outer one even if `cargo` on PATH
/// resolves elsewhere.
fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

/// `cargo xtask coverage [args...]` — shell out to `remu64-coverage`.
///
/// This task is a launcher and nothing more. The measurement itself lives in
/// its own workspace member, where it can have `iced-x86` as a dependency and
/// unit tests of its own; `xtask` stays dependency-free, which is the property
/// its module documentation argues for at the top of this file.
///
/// The child's exit code is passed through rather than collapsed, because a
/// non-zero coverage run means something specific — a sample path that is not
/// on this host, or an encoding whose probe did not come back — and a caller
/// scripting this needs to see it.
/// `cargo xtask funcpeval [args...]` — shell out to `rdex`'s `funcpeval`
/// example (wave 6 task T11c).
///
/// A launcher like [`run_coverage`], for the same reason: the measurement
/// needs `rdex`'s function map, and `xtask` stays dependency-free. The child's
/// exit code is passed through, because "no sample was found under that root"
/// and "a sample could not be measured" are both non-zero and both mean
/// something a caller needs to see — a measurement that measured nothing is
/// not a green result.
fn run_funcpeval(forwarded: &[String]) -> ExitCode {
    let cargo = cargo_bin();
    let args = funcpeval_args(forwarded);
    eprintln!("$ cargo {}", args.join(" "));
    let status = match Command::new(&cargo).args(&args).status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!("xtask: could not launch `{cargo}`: {err}");
            return ExitCode::from(1);
        }
    };
    if status.success() {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(exit_code_byte(status.code().unwrap_or(1)))
}

// ---------------------------------------------------------------------------
// `cargo xtask fuzz` — rdex's fuzz targets, off-line (task FUZZ)
// ---------------------------------------------------------------------------

/// Where the fuzz crate lives, from the workspace root: its own workspace,
/// outside this one's members, built on nightly with libFuzzer.
const FUZZ_DIR: &str = "rdex/fuzz";

/// The committed seeds, one directory per target: under `rdex/tests/`, not
/// under the fuzz crate, because `cargo package` leaves a nested package
/// out and the replay test that reads them (`tests/fuzz_regressions.rs`)
/// ships with rdex (task FUZZ fix round 1, review N4). The fuzzer reads
/// them as its second corpus directory and never writes there.
const FUZZ_SEEDS: &str = "rdex/tests/fuzz_seeds";

/// Workers `cargo xtask fuzz` runs when `--jobs` is not given: four, which
/// leaves most of a shared host's cores to everything else on it (the brief
/// of task FUZZ).
const FUZZ_DEFAULT_JOBS: u32 = 4;

/// The per-input time limit, in seconds, past which libFuzzer names an
/// input a `timeout-*` artifact, per target: 2 s for the readers that take
/// microseconds to milliseconds an input in the fuzz build, 10 s for
/// `pointer_tables`, whose input is a whole image through every door. Task
/// FUZZ fix round 1 (review M5) replaced one 20 s limit, which let a
/// 0.2 ms `clr_metadata` input grow 100,000 times before anything named it;
/// each oracle also holds its own CPU time to a bound linear in the input
/// (`rdex/tests/fuzz_oracles/work.rs`), so this is the outer net.
fn fuzz_input_timeout(target: &str) -> u32 {
    if target == "pointer_tables" { 10 } else { 2 }
}

/// The time, in seconds, past which libFuzzer writes a `slow-unit-*`
/// artifact (`-report_slow_units`): a quarter of the target's timeout. Slow
/// units are counted and printed apart from the findings (review M5): not a
/// failure, but a number a reader of the run sees.
fn fuzz_slow_unit(target: &str) -> u32 {
    (fuzz_input_timeout(target) / 4).max(1)
}

/// One `cargo xtask fuzz` run, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FuzzRun {
    target: String,
    seconds: u64,
    jobs: u32,
    /// The growing corpus: `target/fuzz/<target>/corpus` unless `--corpus`.
    corpus: PathBuf,
}

impl FuzzRun {
    /// Where the run keeps what it found: `target/fuzz/<target>/`.
    fn home(root: &Path, target: &str) -> PathBuf {
        root.join("target").join("fuzz").join(target)
    }
}

/// The fuzz targets `rdex/fuzz/Cargo.toml` declares, read from it — never a
/// list kept by hand beside it.
fn fuzz_targets(root: &Path) -> Result<Vec<String>, String> {
    let manifest = root.join(FUZZ_DIR).join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest)
        .map_err(|error| format!("reading {}: {error}", manifest.display()))?;
    let mut targets = Vec::new();
    let mut in_bin = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
        } else if in_bin && let Some(name) = line.strip_prefix("name = ") {
            targets.push(name.trim_matches('"').to_string());
        }
    }
    if targets.is_empty() {
        return Err(format!("{} declares no [[bin]] target", manifest.display()));
    }
    Ok(targets)
}

/// `cargo xtask fuzz <target> --time <seconds> [--jobs <n>] [--corpus <dir>]`.
fn parse_fuzz_args(args: &[String], root: &Path, targets: &[String]) -> Result<FuzzRun, String> {
    let mut target = None;
    let mut seconds = None;
    let mut jobs = FUZZ_DEFAULT_JOBS;
    let mut corpus = None;
    let mut at = 0;
    while at < args.len() {
        let value = |name: &str| {
            args.get(at + 1)
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match args[at].as_str() {
            "--time" => {
                let text = value("--time")?;
                seconds =
                    Some(text.parse::<u64>().ok().filter(|&s| s > 0).ok_or_else(|| {
                        format!("--time takes whole seconds above 0, not `{text}`")
                    })?);
                at += 2;
            }
            "--jobs" => {
                let text = value("--jobs")?;
                jobs = text
                    .parse::<u32>()
                    .ok()
                    .filter(|&j| j > 0)
                    .ok_or_else(|| format!("--jobs takes a number above 0, not `{text}`"))?;
                at += 2;
            }
            "--corpus" => {
                corpus = Some(PathBuf::from(value("--corpus")?));
                at += 2;
            }
            flag if flag.starts_with('-') => return Err(format!("unknown option `{flag}`")),
            name if target.is_none() => {
                target = Some(name.to_string());
                at += 1;
            }
            extra => return Err(format!("one target at a time; `{extra}` is a second")),
        }
    }
    let target = target.ok_or_else(|| format!("name a target: {}", targets.join(", ")))?;
    if !targets.contains(&target) {
        return Err(format!(
            "`{target}` is not a fuzz target of {FUZZ_DIR}/Cargo.toml: {}",
            targets.join(", ")
        ));
    }
    let seconds = seconds.ok_or(
        "--time <seconds> is required: fuzzing is open-ended, and a run says how long it is",
    )?;
    let corpus = corpus.unwrap_or_else(|| FuzzRun::home(root, &target).join("corpus"));
    Ok(FuzzRun {
        target,
        seconds,
        jobs,
        corpus,
    })
}

/// The `cargo` arguments that run `run` (through `rustup run nightly`,
/// since cargo-fuzz needs nightly and this workspace pins stable).
///
/// * `-a -s none`: overflow checks and debug assertions on, as the fuzz
///   oracles assume, and no sanitizer — the readers are safe Rust, and
///   AddressSanitizer on Windows MSVC needs a runtime this host's cargo
///   does not link.
/// * The committed seeds are the second corpus directory: read, never
///   written.
/// * `-fork`: `jobs` worker processes, and `-ignore_crashes`,
///   `-ignore_timeouts`, `-ignore_ooms` so a finding is saved and the run
///   goes on to the next one.
/// * `-rss_limit_mb=4096`, and `-max_len=65536` (the largest committed seed
///   is 60 KiB).
fn fuzz_args(run: &FuzzRun, root: &Path) -> Vec<String> {
    let home = FuzzRun::home(root, &run.target);
    let seeds = root.join(FUZZ_SEEDS).join(&run.target);
    let artifacts = format!("-artifact_prefix={}/", home.join("artifacts").display());
    let mut args: Vec<String> = [
        "run",
        "nightly",
        "cargo",
        "fuzz",
        "run",
        "--fuzz-dir",
        FUZZ_DIR,
        "-a",
        "-s",
        "none",
        &run.target,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.push(run.corpus.display().to_string());
    args.push(seeds.display().to_string());
    args.push("--".to_string());
    args.extend([
        format!("-fork={}", run.jobs),
        "-ignore_crashes=1".to_string(),
        "-ignore_timeouts=1".to_string(),
        "-ignore_ooms=1".to_string(),
        format!("-timeout={}", fuzz_input_timeout(&run.target)),
        format!("-report_slow_units={}", fuzz_slow_unit(&run.target)),
        "-rss_limit_mb=4096".to_string(),
        "-max_len=65536".to_string(),
        format!("-max_total_time={}", run.seconds),
        artifacts,
        "-print_final_stats=1".to_string(),
    ]);
    args
}

/// `cargo xtask fuzz <target> --time <seconds> [--jobs <n>] [--corpus <dir>]`
/// — run one of rdex's fuzz targets off-line (task FUZZ).
///
/// Not a gate step: fuzzing is open-ended, and what it finds is committed
/// as a regression input under `rdex/tests/fuzz_regressions/<target>/`,
/// which `tests/fuzz_regressions.rs` (and, for `clr_metadata`, the host
/// oracle's batch leg) replays on every `cargo test`. That replay is the
/// gate's part.
///
/// Everything the run writes stays under `target/fuzz/<target>/` —
/// `corpus/`, `artifacts/`, `last/` — and libFuzzer's `-fork` scratch goes
/// to `target/fuzz/tmp/` (`TEMP`/`TMP`), so a run on a host whose system
/// drive is small does not fill it. `RDEX_FUZZ_LAST_INPUT_DIR` is set for
/// `pointer_tables` only: its inputs run a few dozen a second, where writing
/// each one down costs nothing and is the only record of an input a process
/// dies on without a panic (`rdex/fuzz/fuzz_targets/last_input.rs`); the
/// `clr_metadata` target runs thousands a second, where it would cost the
/// run.
fn run_fuzz(args: &[String]) -> ExitCode {
    let root = workspace_root();
    let targets = match fuzz_targets(&root) {
        Ok(targets) => targets,
        Err(error) => {
            eprintln!("xtask: {error}");
            return ExitCode::from(1);
        }
    };
    let run = match parse_fuzz_args(args, &root, &targets) {
        Ok(run) => run,
        Err(error) => {
            eprintln!("xtask fuzz: {error}");
            eprintln!(
                "usage: cargo xtask fuzz <target> --time <seconds> [--jobs <n>] [--corpus <dir>]"
            );
            return ExitCode::from(2);
        }
    };
    let home = FuzzRun::home(&root, &run.target);
    let temp = root.join("target").join("fuzz").join("tmp");
    for dir in [&run.corpus, &home.join("artifacts"), &temp] {
        if let Err(error) = std::fs::create_dir_all(dir) {
            eprintln!("xtask fuzz: creating {}: {error}", dir.display());
            return ExitCode::from(1);
        }
    }
    let args = fuzz_args(&run, &root);
    eprintln!("$ rustup {}", args.join(" "));
    let mut command = Command::new("rustup");
    command
        .args(&args)
        .current_dir(&root)
        .env("TEMP", &temp)
        .env("TMP", &temp);
    if run.target == "pointer_tables" {
        command.env("RDEX_FUZZ_LAST_INPUT_DIR", home.join("last"));
    }
    let status = match command.status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!(
                "xtask: could not launch `rustup`: {err} (cargo-fuzz and a nightly toolchain are needed)"
            );
            return ExitCode::from(1);
        }
    };
    let artifacts: Vec<String> = std::fs::read_dir(home.join("artifacts"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let (slow, found): (Vec<&String>, Vec<&String>) = artifacts
        .iter()
        .partition(|name| name.starts_with("slow-unit-"));
    eprintln!(
        "\nfuzz {}: corpus {}, artifacts {} ({} finding(s): crash-*, timeout-*, oom-*; {} slow unit(s), over {} s)",
        run.target,
        run.corpus.display(),
        home.join("artifacts").display(),
        found.len(),
        slow.len(),
        fuzz_slow_unit(&run.target)
    );
    eprintln!(
        "a finding is committed under rdex/tests/fuzz_regressions/{}/, named for what it found, and replayed by `cargo test -p rdex --test fuzz_regressions`",
        run.target
    );
    if run.target == "clr_metadata" {
        eprintln!(
            "the corpus against System.Reflection.Metadata: RDEX_FUZZ_CORPUS={} cargo test -p rdex --test clr_metadata_host_oracle every_clr_metadata_fuzz_input -- --nocapture",
            run.corpus.display()
        );
    }
    if status.success() {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(exit_code_byte(status.code().unwrap_or(1)))
}

fn run_coverage(forwarded: &[String]) -> ExitCode {
    let cargo = cargo_bin();
    let args = coverage_args(forwarded);
    eprintln!("$ cargo {}", args.join(" "));
    let status = match Command::new(&cargo).args(&args).status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!("xtask: could not launch `{cargo}`: {err}");
            return ExitCode::from(1);
        }
    };
    if status.success() {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(exit_code_byte(status.code().unwrap_or(1)))
}

/// One cargo test binary's printed totals, summed across a `--workspace` run.
///
/// Cargo prints `test result: ok. N passed; F failed; I ignored; ...` once per
/// test target. The gate used to inherit stdio and throw that line away, so a
/// green step could not say how many comparisons actually ran. Adding it up is
/// a summary, not a new oracle: leftover `ignored` after `REQUIRE_*` is
/// `#[ignore]` / cfg, not a host-capability skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct CargoTestSummary {
    binaries: usize,
    passed: usize,
    failed: usize,
    ignored: usize,
}

impl CargoTestSummary {
    fn render(self) -> String {
        format!(
            "test-summary: {} binaries, {} passed, {} failed, {} ignored",
            self.binaries, self.passed, self.failed, self.ignored
        )
    }
}

fn count_before_word(fragment: &str, word: &str) -> Option<usize> {
    let tokens: Vec<&str> = fragment.split_whitespace().collect();
    for i in 0..tokens.len() {
        let token = tokens[i].trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if token == word && i > 0 {
            let n = tokens[i - 1].trim_matches(|c: char| !c.is_ascii_digit());
            if let Ok(v) = n.parse::<usize>() {
                return Some(v);
            }
        }
    }
    None
}

fn parse_cargo_test_summary(text: &str) -> CargoTestSummary {
    let mut summary = CargoTestSummary::default();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("test result:") else {
            continue;
        };
        summary.binaries += 1;
        summary.passed += count_before_word(rest, "passed").unwrap_or(0);
        summary.failed += count_before_word(rest, "failed").unwrap_or(0);
        summary.ignored += count_before_word(rest, "ignored").unwrap_or(0);
    }
    summary
}

/// Run `command` with stdout/stderr teed to this process's stderr, collecting
/// a UTF-8-lossy copy for parsers. Stderr is the gate's log; cargo's own
/// stdout (test harness) is copied there so a human still sees live output.
fn run_command_tee(command: &mut Command) -> std::io::Result<(std::process::ExitStatus, String)> {
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let out_h = thread::spawn(move || tee_stream(&mut stdout));
    let err_h = thread::spawn(move || tee_stream(&mut stderr));
    let status = child.wait()?;
    let out = out_h.join().unwrap_or_default();
    let err = err_h.join().unwrap_or_default();
    let mut captured = out;
    captured.push_str(&err);
    Ok((status, captured))
}

fn tee_stream(reader: &mut dyn Read) -> String {
    let mut collected = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                let _ = std::io::stderr().write_all(chunk);
                collected.extend_from_slice(chunk);
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

fn run_gate() -> ExitCode {
    let started = Instant::now();
    let total = GATE.len() + 1;

    eprintln!("== [1/{total}] preflight ==");
    let facts = HostFacts::detect();
    let store_line = symbol_store_pass_line(&facts);
    let metadata_line = metadata_store_pass_line(&facts);
    if let Err(why) = preflight(facts) {
        return fail("preflight", &why, 1);
    }
    eprintln!("{store_line}");
    eprintln!("{metadata_line}");
    eprintln!(
        "host: x86-64 Windows with AVX — the differential oracle will really run; {}; pefile {}",
        semver_checks_version().unwrap_or_else(|| "cargo-semver-checks (version unknown)".into()),
        pefile_version().unwrap_or_else(|| "(version unknown)".into())
    );

    // Which tree was this result about? Measured before the first step and again
    // after the last, because a gate is routinely run beside worktrees that
    // contend for cargo's package-cache lock, and this project has twice had to
    // throw away a green run it could not prove was about the tree in hand.
    //
    // **This does not prove cargo read this tree**, and saying so is the point.
    // Cargo decides what to rebuild from source *mtimes*, not content: a file
    // whose bytes change while its mtime does not is invisible to it, and was
    // measured to be invisible to the whole gate. What the digest answers is the
    // question that is actually asked in practice -- "did the tree move under
    // me, and which tree was this result about" -- and the mtime-preserving case
    // is not reachable by accident, since `git checkout`, `git stash`, every
    // editor and every `sed -i` move the mtime.
    let workspace = workspace_root();
    let before_tree = match tree_digest(&workspace) {
        Ok(digest) => Some(digest),
        Err(why) => {
            eprintln!("note: could not digest the tree ({why}); the pass line will say so");
            None
        }
    };
    // Borrowed once here so every `tree_attribution(&workspace, before)` below
    // is spelled identically — `every_step_failure_names_the_tree_it_was_about`
    // counts those call sites in the source.
    let before = before_tree.as_ref();
    // The commit a green run on main publishes (`advance_facts_marker`),
    // read before the first step so a HEAD that moved mid-run is not it.
    let head_at_start = Command::new("git")
        .arg("-C")
        .arg(&workspace)
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string());

    let cargo = cargo_bin();

    for (index, step) in GATE.iter().enumerate() {
        let line = describe(step);
        eprintln!("\n== [{}/{total}] {} ==", index + 2, step.name);
        // The api step prints its own line, with the baseline hash appended.
        if step.name != "api" {
            eprintln!("$ {line}");
        }
        let step_started = Instant::now();

        // The api step is not a bare `cargo` invocation: its last argument
        // is read from a file and its verdict has a second input (git). One
        // more branch here rather than a second launch site, so the failure
        // that names no tree stays the one that could not launch cargo.
        if step.name == "api" {
            match run_api_step(&workspace, &cargo, step) {
                Ok(line) => {
                    eprintln!("{line}");
                    eprintln!(
                        "-- {} ok in {:.1}s --",
                        step.name,
                        step_started.elapsed().as_secs_f64()
                    );
                    continue;
                }
                Err(why) => {
                    return fail(
                        step.name,
                        &format!(
                            "{why}\nThis step proves: {}.{}",
                            step.proves,
                            tree_attribution(&workspace, before)
                        ),
                        1,
                    );
                }
            }
        }

        let mut command = Command::new(&cargo);
        command.args(step.args);
        for (key, value) in step.env {
            command.env(key, value);
        }

        // The test step is teed so its `test result:` lines can be summed
        // into one `test-summary:` line; every other step inherits stdio.
        // One launch site, so the one failure that names no tree stays one.
        let launched = if step.name == "test" {
            run_command_tee(&mut command).map(|(status, captured)| {
                let summary = parse_cargo_test_summary(&captured);
                eprintln!("{}", summary.render());
                if summary.binaries == 0 {
                    eprintln!(
                        "note: no `test result:` lines parsed; cargo output format may have changed, so this summary is not a measurement"
                    );
                }
                status
            })
        } else {
            command.status()
        };
        let status = match launched {
            Ok(status) => status,
            Err(err) => {
                return fail(step.name, &format!("could not launch `{cargo}`: {err}"), 1);
            }
        };

        if !status.success() {
            let code = status.code().unwrap_or(1);
            if let Some(what) = os_refused_to_start_it(code) {
                return fail(
                    step.name,
                    &format!(
                        "`{line}` exited with {code:#010x}: {what}.\n\n\
                         **Nothing was measured.** This is not a failing test and not a \
                         code defect — the process did not start, so the step proved \
                         nothing either way. Do not read it as a red gate; fix the host \
                         condition and run it again. Point TMP and TEMP at a drive with \
                         room, then re-run `{line}`.{}",
                        tree_attribution(&workspace, before)
                    ),
                    exit_code_byte(code),
                );
            }
            return fail(
                step.name,
                &format!(
                    "`{line}` exited with {code}.\nThis step proves: {}.\nRe-run it \
                     on its own to see the failure in isolation.{}",
                    step.proves,
                    tree_attribution(&workspace, before)
                ),
                exit_code_byte(code),
            );
        }

        // The step's follow-up commands, same env, each must pass. A
        // follow-up that cannot launch is folded into the same failure as
        // one that fails: cargo *did* launch for this step's first command,
        // so this is not the "could not launch cargo at all" case.
        for then in step.then {
            let mut command = Command::new(&cargo);
            command.args(*then);
            for (key, value) in step.env {
                command.env(key, value);
            }
            let then_line = format!("cargo {}", then.join(" "));
            eprintln!("$ {then_line}");
            let outcome = command.status();
            let passed = outcome.as_ref().is_ok_and(|status| status.success());
            if !passed {
                let why = match outcome {
                    Ok(status) => format!("exited with {}", status.code().unwrap_or(1)),
                    Err(err) => format!("could not launch: {err}"),
                };
                return fail(
                    step.name,
                    &format!(
                        "`{then_line}` {why}.\nThis step proves: {}.\nRe-run it \
                         on its own to see the failure in isolation.{}",
                        step.proves,
                        tree_attribution(&workspace, before)
                    ),
                    1,
                );
            }
        }

        eprintln!(
            "-- {} ok in {:.1}s --",
            step.name,
            step_started.elapsed().as_secs_f64()
        );
    }

    let elapsed = started.elapsed().as_secs_f64();
    match (before, tree_digest(&workspace)) {
        (Some(was), Ok(now)) if was.same_as(&now) => {
            let (hash, counted) = (was.hash, was.counted());
            // Every step passed and the tree is the one they ran on: the one
            // place the facts marker may move (R11 fix round 4).
            let marker = match advance_facts_marker(&workspace, head_at_start.as_deref()) {
                Ok(outcome) => outcome,
                Err(why) => {
                    return fail(
                        "facts marker",
                        &format!(
                            "all {total} steps passed on tree {hash:016x}, but {FACTS_MARKER_REF} could not be moved: {why}. The publication this green run makes was not recorded, so an edit of what main now holds would not be red; fix git and re-run the gate."
                        ),
                        1,
                    );
                }
            };
            eprintln!("{}", marker.line);
            eprintln!(
                "\n{}",
                gate_pass_line(total, elapsed, hash, &counted, &marker)
            );
        }
        (Some(was), Ok(now)) => {
            return fail(
                "tree",
                &format!(
                    "the tree changed while the gate was running: {} digesting \
                     {:016x} before the first step, {} digesting {:016x} after \
                     the last.\n\nWhat moved: {}.\n\nEvery step above passed, but they \
                     did not all run against the same sources, so this result is about \
                     no tree in particular. Nothing here says which half is good. \
                     Re-run the gate on a settled tree.\n\nIf the file named is \
                     `Cargo.lock`, cargo rewrote it mid-run: the steps were built \
                     against two different dependency sets, and the tree to re-run \
                     against is the second one.",
                    was.counted(),
                    was.hash,
                    now.counted(),
                    now.hash,
                    was.what_moved(&now),
                ),
                1,
            );
        }
        _ => {
            eprintln!(
                "\ngate: all {total} steps passed in {elapsed:.1}s \
                 (tree not digested — see the note above; this result is not pinned to a tree)"
            );
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("gate") if args.len() == 1 => run_gate(),
        Some("gate") => {
            eprintln!("xtask: `gate` takes no arguments, got {:?}", &args[1..]);
            ExitCode::from(2)
        }
        // Unlike `gate`, this one forwards whatever follows: a path, a `@list`,
        // or nothing at all for the checked-in reference sample.
        Some("coverage") => run_coverage(&args[1..]),
        // Forwards `--corpus <dir>`, `--only <substring>` and `--quiet`; the
        // corpus is not in this repository and never will be.
        Some("funcpeval") => run_funcpeval(&args[1..]),
        // Also forwards: `--recheck`, and any subset of the scope by slug.
        Some("mutants") => run_mutants(&args[1..]),
        // Forwards `--quick` and nothing else; the protocol is the record's.
        Some("bench") => run_bench(&args[1..]),
        // `<target> --time <seconds>`, and `--jobs` and `--corpus`; task FUZZ.
        Some("fuzz") => run_fuzz(&args[1..]),
        Some("help" | "-h" | "--help") => {
            usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("xtask: unknown task `{other}`");
            usage();
            ExitCode::from(2)
        }
        None => {
            eprintln!("xtask: no task given");
            usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPABLE: HostFacts = HostFacts {
        windows: true,
        x86_64: true,
        avx: true,
        mode32: true,
        semver_checks: true,
        pefile: true,
        missing_pdbs: Vec::new(),
        unreadable_pdb_keys: Vec::new(),
        verified_pdbs: 0,
        symbol_roots: Vec::new(),
        published_ref: true,
        metadata_problems: Vec::new(),
        verified_metadata: 0,
        metadata_root: String::new(),
    };

    #[test]
    fn a_capable_host_passes_preflight() {
        assert!(preflight(CAPABLE).is_ok());
    }

    /// Task HOS: a host whose symbol store lacks a PDB a strict leg compares
    /// is refused at the pre-flight, naming each image, the roots it looked
    /// in and the fetch command — never a leg that reads zero, and never a
    /// red twenty minutes later one module per run.
    #[test]
    fn a_host_whose_symbol_store_lacks_a_pdb_is_refused_by_name() {
        let err = preflight(HostFacts {
            missing_pdbs: vec![
                "C:\\Windows\\SysWOW64\\kernelbase.dll needs wkernelbase.pdb\\F1C6 — symchk …"
                    .to_string(),
                "C:\\Windows\\SysWOW64\\user32.dll needs wuser32.pdb\\710C — symchk …".to_string(),
            ],
            symbol_roots: vec!["D:\\empty".to_string()],
            ..CAPABLE
        })
        .expect_err("a store missing a gate PDB must not pass the pre-flight");
        assert!(err.contains("the PDB of 2 image(s)"), "{err}");
        assert!(
            err.contains("SysWOW64\\kernelbase.dll needs wkernelbase.pdb"),
            "{err}"
        );
        assert!(
            err.contains("SysWOW64\\user32.dll needs wuser32.pdb"),
            "{err}"
        );
        assert!(err.contains("Roots searched: D:\\empty"), "{err}");
        assert!(err.contains("do not skip"), "{err}");
    }

    /// Task HOS: the pre-flight's lists are parsed out of
    /// `rdex/tests/symbol_store/mod.rs`, so a reshaped constant would make
    /// them empty and the check vacuous — an instrument that cannot fail.
    /// Held here: both lists are read, the defaults name the project's store
    /// on `D:`, and every entry is an image under `C:\Windows`, the SysWOW64
    /// twins among them.
    #[test]
    fn the_symbol_store_lists_are_read_from_their_file() {
        let roots = const_string_list(SYMBOL_STORE_SOURCE, "DEFAULT_ROOTS");
        assert_eq!(roots, vec!["D:\\remu64-symbols", "C:\\Symbols"]);
        let images = const_string_list(SYMBOL_STORE_SOURCE, "GATE_IMAGES");
        assert!(images.len() >= 20, "{images:?}");
        assert!(
            images.iter().all(|p| p.starts_with("C:\\Windows\\")),
            "{images:?}"
        );
        assert!(
            images.contains(&"C:\\Windows\\SysWOW64\\combase.dll".to_string()),
            "{images:?}"
        );
        let check = check_gate_pdbs(&[]);
        let (verified, missing) = (check.verified, check.missing);
        assert_eq!((verified, missing.len()), (0, images.len()), "{missing:?}");
    }

    /// Task HOS fix round 1, the defect the review found: `System32` and
    /// `SysWOW64` `combase.dll` both name `combase.pdb`, with different keys,
    /// and a pre-flight that looked for the name alone passed a store holding
    /// only the x64 one (measured red on 9a74c52: its `missing_gate_pdbs`
    /// did not name combase). Here a store with exactly the x64 key is built
    /// from the image's own record, and the SysWOW64 twin is named with its
    /// key while the x64 one is verified.
    #[cfg(windows)]
    #[test]
    fn a_store_with_only_the_x64_combase_key_is_refused_naming_the_syswow64_twin() {
        let x64 = std::fs::read("C:\\Windows\\System32\\combase.dll").unwrap();
        let x86 = std::fs::read("C:\\Windows\\SysWOW64\\combase.dll").unwrap();
        let (name, key) = rsds_key(&x64).unwrap();
        let (x86_name, x86_key) = rsds_key(&x86).unwrap();
        assert_eq!(
            (name.as_str(), x86_name.as_str()),
            ("combase.pdb", "combase.pdb")
        );
        assert_ne!(key, x86_key, "the twins' keys are the point of this test");
        let root = std::env::temp_dir().join(format!("xtask-hos-store-{}", std::process::id()));
        let dir = root.join(&name).join(&key);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(&name), b"").unwrap();
        let check = check_gate_pdbs(&[root.display().to_string()]);
        let (verified, missing) = (check.verified, check.missing);
        assert!(check.unreadable.is_empty(), "{:?}", check.unreadable);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(verified, 1, "{missing:?}");
        let twin = format!("C:\\Windows\\SysWOW64\\combase.dll needs combase.pdb\\{x86_key}");
        assert!(
            missing.iter().any(|line| line.starts_with(&twin)),
            "{twin}\n{missing:#?}"
        );
        assert!(
            !missing
                .iter()
                .any(|line| line.starts_with("C:\\Windows\\System32\\combase.dll")),
            "{missing:#?}"
        );
        let err = preflight(HostFacts {
            missing_pdbs: missing,
            symbol_roots: vec![root.display().to_string()],
            ..CAPABLE
        })
        .expect_err("a store without the SysWOW64 combase key must be refused");
        assert!(err.contains(&twin), "{err}");
    }

    /// A PE32+ image cut to what `rsds_key` reads (fix round 2): one section
    /// at RVA 0x1000 whose `PointerToRawData` is `raw_pointer`, an optional
    /// header of `optional_size` bytes declaring `rva_count` data
    /// directories, and the debug entry (index 6) at RVA 0x1010, 28 bytes.
    fn crafted_pe(optional_size: u16, rva_count: u32, raw_pointer: u32) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        b[coff + 16..coff + 18].copy_from_slice(&optional_size.to_le_bytes());
        let optional = coff + 20;
        b[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        b[optional + 108..optional + 112].copy_from_slice(&rva_count.to_le_bytes());
        let debug = optional + 112 + 6 * 8;
        b[debug..debug + 4].copy_from_slice(&0x1010u32.to_le_bytes());
        b[debug + 4..debug + 8].copy_from_slice(&28u32.to_le_bytes());
        let section = optional + usize::from(optional_size);
        b[section + 8..section + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        b[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[section + 20..section + 24].copy_from_slice(&raw_pointer.to_le_bytes());
        b
    }

    /// The control: a well-formed crafted header parses as far as the debug
    /// directory, which holds no CodeView entry.
    #[test]
    fn a_crafted_header_is_read_as_far_as_its_debug_directory() {
        assert_eq!(
            rsds_key(&crafted_pe(240, 16, 0x200)),
            Err("no RSDS record in the debug directory".to_string())
        );
    }

    /// Fix round 2: a `PointerToRawData` near `u32::MAX` is a named refusal,
    /// never an overflow panic in a dev-profile pre-flight.
    #[test]
    fn a_section_offset_that_overflows_is_refused_by_name() {
        assert_eq!(
            rsds_key(&crafted_pe(240, 16, 0xFFFF_FFF8)),
            Err("section offset overflows".to_string())
        );
    }

    /// Fix round 2: an optional header too short to hold the debug entry, or
    /// declaring six data directories or fewer, has no debug directory — its
    /// bytes past the end are the section table, never read as one.
    #[test]
    fn a_header_without_a_debug_entry_is_refused_by_name() {
        for (optional_size, rva_count) in [(112u16, 16u32), (167, 16), (240, 6), (240, 0)] {
            assert_eq!(
                rsds_key(&crafted_pe(optional_size, rva_count, 0x200)),
                Err("no debug directory entry".to_string()),
                "SizeOfOptionalHeader {optional_size}, NumberOfRvaAndSizes {rva_count}"
            );
        }
    }

    /// Fix round 2: the fetch command names the first root searched, not the
    /// default store, when `RDEX_SYMBOL_STORE` names another.
    #[cfg(windows)]
    #[test]
    fn the_fetch_command_names_the_first_root_searched() {
        let check = check_gate_pdbs(&["E:\\elsewhere".to_string(), "C:\\Symbols".to_string()]);
        assert!(!check.missing.is_empty());
        assert!(
            check
                .missing
                .iter()
                .all(|line| line.contains("\"srv*E:\\elsewhere*https://msdl.microsoft.com")),
            "{:#?}",
            check.missing
        );
    }

    /// Fix round 2: an image whose key cannot be read is counted as such,
    /// not as a PDB the store lacks.
    #[test]
    fn an_unreadable_image_is_counted_apart_from_a_missing_pdb() {
        let err = preflight(HostFacts {
            unreadable_pdb_keys: vec![
                "C:\\Windows\\System32\\gone.dll: cannot be read".to_string(),
            ],
            ..CAPABLE
        })
        .expect_err("an image whose key cannot be read must not pass");
        assert!(
            err.contains("1 image(s) whose PDB key could not be read"),
            "{err}"
        );
        assert!(!err.contains("lacks the PDB"), "{err}");
    }
    /// The pre-flight reads the `RSDS` record the way `symstore` spells the
    /// key: `SysWOW64\ntdll.dll` names `wntdll.pdb`, and the key is 32 hex
    /// digits of GUID and the age.
    #[cfg(windows)]
    #[test]
    fn the_rsds_record_is_read_as_symstore_spells_it() {
        let (name, key) =
            rsds_key(&std::fs::read("C:\\Windows\\SysWOW64\\ntdll.dll").unwrap()).unwrap();
        assert_eq!(name, "wntdll.pdb");
        assert!(key.len() > 32, "{key}");
        assert!(
            key.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()),
            "{key}"
        );
        assert!(rsds_key(b"not a PE").is_err());
    }

    /// The pass line names the roots it verified (fix round 1).
    #[test]
    fn the_store_pass_line_names_its_roots() {
        let line = symbol_store_pass_line(&HostFacts {
            verified_pdbs: 25,
            symbol_roots: vec!["D:\\remu64-symbols".into(), "C:\\Symbols".into()],
            ..CAPABLE
        });
        assert_eq!(
            line,
            "symbol store: the PDBs of 25 image(s) verified by name, GUID and age in D:\\remu64-symbols; C:\\Symbols"
        );
    }

    /// The hand-written SHA-256 is FIPS 180-4's: the NIST example vectors
    /// (the one-block `abc`, the empty message, the 448-bit message whose
    /// padding needs a second block, the 896-bit two-block message, and a
    /// million `a`), plus the lengths either side of each padding boundary
    /// against `sha256sum`'s answers for them (task R9, slice T0).
    #[test]
    fn the_sha256_is_the_nist_one() {
        let vectors: [(&[u8], &str); 4] = [
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for (message, digest) in vectors {
            assert_eq!(sha256_hex(message), digest, "{message:?}");
        }
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        for (length, digest) in SHA256SUM_BOUNDARIES {
            assert_eq!(
                sha256_hex(&vec![b'a'; *length]),
                *digest,
                "{length} bytes of `a`"
            );
        }
    }

    /// `head -c N /dev/zero | tr '\0' a | sha256sum` for the lengths either
    /// side of the padding boundaries (55/56 bytes: the length fits the last
    /// block or needs another; 63/64/65: a block less one, a whole block, a
    /// block and one; 119/120: the same boundary a block later), taken on
    /// 2026-09-24 with GNU coreutils 8.32's `sha256sum` in Git Bash.
    const SHA256SUM_BOUNDARIES: &[(usize, &str)] = &[
        (
            55,
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        ),
        (
            56,
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
        ),
        (
            63,
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
        ),
        (
            64,
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        ),
        (
            65,
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
        ),
        (
            119,
            "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb",
        ),
        (
            120,
            "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c",
        ),
    ];

    /// A scratch metadata store under TEMP, removed on drop.
    struct ScratchStore(PathBuf);

    impl Drop for ScratchStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Fix round 2 (the controller's probe): a digest that differs from the
    /// true one **only in its last hex character** is refused by name, in
    /// both comparisons — the file's hash against `PINNED`, and the manifest's
    /// line against `PINNED`. A flipped byte changes the whole digest, so
    /// every other injection here survives a compare of only the first half;
    /// a typo at the end of a `PINNED` or `SHA256SUMS` digest would not.
    #[test]
    fn a_digest_wrong_only_in_its_last_character_is_refused() {
        let root = std::env::temp_dir().join(format!("xtask-r9t0-last-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let near = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae";
        assert_eq!(abc[..63], near[..63]);
        std::fs::write(root.join("One.winmd"), b"abc").unwrap();
        let pinned = |digest: &str| {
            vec![vec![
                "One.winmd".to_string(),
                digest.to_string(),
                "Pkg.One 1.0.0".to_string(),
            ]]
        };

        // `PINNED` is wrong in its last character; the file and the manifest
        // are the true bytes and digest.
        std::fs::write(root.join(METADATA_MANIFEST), format!("{abc} *One.winmd\n")).unwrap();
        let check = check_metadata_store(&root, &pinned(near));
        assert_eq!(check.verified, 0, "{:#?}", check.problems);
        assert_eq!(
            check.problems,
            vec![
                format!(
                    "One.winmd has SHA-256 {abc}, pinned {near}; fetch Pkg.One 1.0.0 from nuget.org by hand"
                ),
                format!("SHA256SUMS says One.winmd is {abc}, pinned {near}"),
            ]
        );

        // The manifest's line is wrong in its last character; `PINNED` and
        // the file agree.
        std::fs::write(root.join(METADATA_MANIFEST), format!("{near} *One.winmd\n")).unwrap();
        let check = check_metadata_store(&root, &pinned(abc));
        assert_eq!(check.verified, 0, "{:#?}", check.problems);
        assert_eq!(
            check.problems,
            vec![format!("SHA256SUMS says One.winmd is {near}, pinned {abc}")]
        );
    }

    /// Task R9, slice T0: a store that is wrong is refused at the pre-flight
    /// naming each failure, all at once. A scratch store of three files whose
    /// digests are NIST's (so the pinned values do not come from the hash
    /// under test) is verified whole; then one file is deleted, one has a
    /// byte flipped and the manifest's line for the third says another
    /// digest, and the refusal names all three, the found and pinned
    /// digests, the package to fetch by hand and the licence.
    #[test]
    fn a_host_whose_metadata_store_is_wrong_is_refused_by_name() {
        let root = std::env::temp_dir().join(format!("xtask-r9t0-store-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let two_block = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let pinned: Vec<Vec<String>> = [
            ("One.winmd", abc, "Pkg.One 1.0.0"),
            ("Two.winmd", two_block, "Pkg.Two 2.0.0"),
            ("three.nupkg", empty, "Pkg.Three 3.0.0"),
        ]
        .iter()
        .map(|(n, d, s)| vec![n.to_string(), d.to_string(), s.to_string()])
        .collect();
        std::fs::write(root.join("One.winmd"), b"abc").unwrap();
        std::fs::write(
            root.join("Two.winmd"),
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        )
        .unwrap();
        std::fs::write(root.join("three.nupkg"), b"").unwrap();
        let manifest = format!("{abc} *One.winmd\n{two_block} *Two.winmd\n{empty} *three.nupkg\n");
        std::fs::write(root.join(METADATA_MANIFEST), &manifest).unwrap();

        // The control: the store as placed is verified, every file.
        let check = check_metadata_store(&root, &pinned);
        assert!(check.problems.is_empty(), "{:#?}", check.problems);
        assert_eq!(check.verified, 3);

        // The three injections, together.
        std::fs::remove_file(root.join("One.winmd")).unwrap();
        std::fs::write(
            root.join("Two.winmd"),
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopr",
        )
        .unwrap();
        let wrong = "1".repeat(64);
        std::fs::write(
            root.join(METADATA_MANIFEST),
            manifest.replace(
                &format!("{empty} *three.nupkg"),
                &format!("{wrong} *three.nupkg"),
            ),
        )
        .unwrap();
        let check = check_metadata_store(&root, &pinned);
        assert_eq!(check.verified, 0, "{:#?}", check.problems);
        assert_eq!(check.problems.len(), 3, "{:#?}", check.problems);
        let flipped = sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopr");
        let err = preflight(HostFacts {
            metadata_problems: check.problems,
            metadata_root: root.display().to_string(),
            ..CAPABLE
        })
        .expect_err("a wrong metadata store must not pass the pre-flight");
        assert!(
            err.contains(&format!(
                "the Windows metadata store {} is not the pinned one: 3 problem(s)",
                root.display()
            )),
            "{err}"
        );
        assert!(
            err.contains("One.winmd is missing from")
                && err.contains("fetch Pkg.One 1.0.0 from nuget.org by hand"),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "Two.winmd has SHA-256 {flipped}, pinned {two_block}; fetch Pkg.Two 2.0.0 from nuget.org by hand"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "SHA256SUMS says three.nupkg is {wrong}, pinned {empty}"
            )),
            "{err}"
        );
        assert!(err.contains("Windows SDK licence"), "{err}");
        assert!(err.contains("never a script"), "{err}");
        assert!(
            err.contains("RDEX_REQUIRE_WIN32_METADATA_ORACLE=1"),
            "{err}"
        );

        // A manifest line in neither `sha256sum` spelling is named by its
        // number, and a manifest that is gone is named, not trusted absent.
        std::fs::write(root.join(METADATA_MANIFEST), "not a manifest line\n").unwrap();
        let check = check_metadata_store(&root, &pinned);
        assert!(
            check.problems.contains(
                &"SHA256SUMS line 1 is not `<sha256> *<name>`: \"not a manifest line\"".to_string()
            ),
            "{:#?}",
            check.problems
        );
        assert!(
            check
                .problems
                .contains(&"SHA256SUMS has no line for three.nupkg".to_string()),
            "{:#?}",
            check.problems
        );
        std::fs::remove_file(root.join(METADATA_MANIFEST)).unwrap();
        let check = check_metadata_store(&root, &pinned);
        assert!(
            check.problems[0].starts_with("SHA256SUMS in ")
                && check.problems[0].contains("cannot be read"),
            "{:#?}",
            check.problems
        );
        assert_eq!(check.verified, 0);
    }

    /// Task R9, slice T0: the pre-flight's list is parsed out of
    /// `rdex/tests/win32_metadata/mod.rs`, so a reshaped constant would make
    /// it empty and the check vacuous. Held here: the four pinned files are
    /// read with 64-hex digests and a package each, the default root is the
    /// project's store, and an empty list is a problem, not a pass.
    #[test]
    fn the_metadata_store_list_is_read_from_its_file() {
        let pinned = const_string_tuples(WIN32_METADATA_SOURCE, "PINNED", 3);
        let names: Vec<&str> = pinned.iter().map(|entry| entry[0].as_str()).collect();
        assert_eq!(
            names,
            [
                "Windows.Win32.winmd",
                "Windows.Wdk.winmd",
                "w32md.nupkg",
                "wdk.nupkg"
            ]
        );
        for entry in &pinned {
            assert!(
                entry[1].len() == 64
                    && entry[1]
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{entry:?}"
            );
            assert!(entry[2].starts_with("Microsoft.Windows."), "{entry:?}");
        }
        assert_eq!(
            const_str(WIN32_METADATA_SOURCE, "DEFAULT_ROOT").as_deref(),
            Some("D:\\remu64-metadata")
        );
        assert!(const_string_tuples(WIN32_METADATA_SOURCE, "PINNED", 5).is_empty());
        let check = check_metadata_store(Path::new("D:\\nowhere"), &[]);
        assert_eq!(check.verified, 0);
        assert!(
            check.problems[0].contains("reads as no list"),
            "{:?}",
            check.problems
        );
    }

    /// The metadata store's pass line is the design's words (§2c).
    #[test]
    fn the_metadata_store_pass_line_names_its_root() {
        let line = metadata_store_pass_line(&HostFacts {
            verified_metadata: 4,
            metadata_root: "D:\\remu64-metadata".into(),
            ..CAPABLE
        });
        assert_eq!(
            line,
            "metadata store: 4 file(s) verified by SHA-256 in D:\\remu64-metadata"
        );
    }

    /// Fix round 1, M4: a `DEFAULT_ROOT` rewritten out of the shape the
    /// pre-flight reads (a raw string, an empty literal) is a named problem
    /// at `[1/N]`, not the empty path, under which every file would be
    /// "missing from" a blank root with no cause given. `RDEX_WIN32_METADATA`
    /// still wins when it is set, and a blank value of it is not a root.
    #[test]
    fn an_unreadable_default_root_is_a_named_problem() {
        assert_eq!(
            metadata_store_root(None, WIN32_METADATA_SOURCE).as_deref(),
            Ok("D:\\remu64-metadata")
        );
        assert_eq!(
            metadata_store_root(Some(" E:\\store ".into()), WIN32_METADATA_SOURCE).as_deref(),
            Ok("E:\\store")
        );
        for reshaped in [
            "pub const DEFAULT_ROOT: &str = r\"D:\\remu64-metadata\";",
            "pub const DEFAULT_ROOT: &str = \"\";",
            "",
        ] {
            let root = metadata_store_root(Some("  ".into()), reshaped);
            let why = root.clone().expect_err(reshaped);
            assert!(
                why.contains("DEFAULT_ROOT in rdex/tests/win32_metadata/mod.rs is not a plain"),
                "{why}"
            );
            let (named, check) = metadata_facts(root);
            assert_eq!((named.as_str(), check.verified), ("(no root)", 0));
            let err = preflight(HostFacts {
                metadata_problems: check.problems,
                metadata_root: named,
                ..CAPABLE
            })
            .expect_err("a store with no root must not pass");
            assert!(
                err.contains(
                    "the Windows metadata store (no root) is not the pinned one: 1 problem(s)"
                ) && err
                    .contains("DEFAULT_ROOT in rdex/tests/win32_metadata/mod.rs is not a plain"),
                "{err}"
            );
        }
    }

    /// Fix round 1, M5: the real detection carries the store check into the
    /// pre-flight. `HostFacts::detect_with` runs every probe `detect` runs,
    /// against a scratch store holding nothing, and the pre-flight must name
    /// that store and a pinned file missing from it. Every other test builds
    /// `HostFacts` by hand, so without this one a `detect` that dropped the
    /// check would move the refusal from `[1/N]` to step 5 unseen.
    #[test]
    fn detect_carries_the_metadata_store_into_the_preflight() {
        let root = std::env::temp_dir().join(format!("xtask-r9t0-detect-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let named = root.display().to_string();
        let facts = HostFacts::detect_with(Ok(named.clone()));
        assert_eq!(facts.metadata_root, named);
        assert_eq!(facts.verified_metadata, 0);
        let err = preflight(facts).expect_err("an empty store must not pass the pre-flight");
        assert!(
            err.contains(&format!(
                "the Windows metadata store {named} is not the pinned one"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!("Windows.Win32.winmd is missing from {named}")),
            "{err}"
        );
        assert!(err.contains("SHA256SUMS in "), "{err}");
    }

    /// The manifest cases both `sha256sum` parsers are held to (fix round 1,
    /// M5): this one and `parse_manifest` in
    /// `rdex/tests/win32_metadata/mod.rs`, whose test runs the same file.
    const MANIFEST_CASES: &str =
        include_str!("../../rdex/tests/win32_metadata/manifest_lines.expected");

    /// Every case of `manifest_lines.expected`, read alone as a one-line
    /// manifest, gives the answer the file states: the entry, the named
    /// malformed line, or nothing.
    #[test]
    fn the_manifest_parser_answers_the_shared_cases() {
        let mut kinds = [0usize; 3];
        for case in MANIFEST_CASES
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (expect, line) = case.split_once(" | ").expect("`<expect> | <line>`");
            let line = line
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace("\\u{feff}", "\u{feff}");
            let (entries, malformed) = parse_sha256sums(&line);
            if expect == "malformed" {
                kinds[1] += 1;
                assert!(entries.is_empty(), "{case}: {entries:?}");
                assert_eq!(
                    malformed,
                    vec![format!(
                        "SHA256SUMS line 1 is not `<sha256> *<name>`: {:?}",
                        line.trim_end_matches('\r')
                    )],
                    "{case}"
                );
            } else if expect == "skip" {
                kinds[2] += 1;
                assert!(entries.is_empty() && malformed.is_empty(), "{case}");
            } else {
                let entry = expect.strip_prefix("ok ").expect("ok, malformed or skip");
                let (name, digest) = entry.rsplit_once(' ').expect("ok <name> <digest>");
                kinds[0] += 1;
                assert!(malformed.is_empty(), "{case}: {malformed:?}");
                assert_eq!(
                    entries,
                    vec![(name.to_string(), digest.to_string())],
                    "{case}"
                );
            }
        }
        assert!(kinds[0] >= 6 && kinds[1] >= 9 && kinds[2] >= 1, "{kinds:?}");
    }

    /// A scratch git repository under TEMP, named per process and test,
    /// removed on drop.
    struct ScratchRepo {
        path: PathBuf,
    }

    impl ScratchRepo {
        fn new(name: &str) -> ScratchRepo {
            let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(path.join("rdex")).expect("scratch repo");
            let repo = ScratchRepo { path };
            repo.git(&["init", "-q"]);
            repo.git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
            repo.git(&["config", "user.email", "t@t"]);
            repo.git(&["config", "user.name", "t"]);
            repo.git(&["config", "commit.gpgsign", "false"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String {
            let output = Command::new("git")
                .arg("-C")
                .arg(&self.path)
                .args(args)
                .output()
                .expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }

        fn write(&self, rel: &str, text: &str) {
            std::fs::write(self.path.join(rel), text).expect("write");
        }

        fn commit(&self, message: &str) -> String {
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "-m", message]);
            self.git(&["rev-parse", "HEAD"])
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// What `run_gate` does on a green run on `main`, in a scratch repo: move
    /// the marker to `HEAD` (`advance_facts_marker` with the `HEAD` read at
    /// the start).
    fn green_gate(repo: &ScratchRepo) -> String {
        green_gate_outcome(repo).line
    }

    fn green_gate_outcome(repo: &ScratchRepo) -> MarkerOutcome {
        let head = repo.git(&["rev-parse", "HEAD"]);
        advance_facts_marker(&repo.path, Some(&head)).expect("git works in the scratch repo")
    }

    /// The pass line a green gate in `repo` prints, with fixed timings.
    fn green_gate_pass_line(repo: &ScratchRepo) -> String {
        gate_pass_line(
            6,
            1.0,
            0xabc,
            "1 .rs + 1 data files",
            &green_gate_outcome(repo),
        )
    }

    fn marker(repo: &ScratchRepo) -> String {
        repo.git(&["rev-parse", FACTS_MARKER_REF])
    }

    /// R11 fix round 2: the guard compares with the record the branch
    /// *inherited* (at its merge base with each ref), not with the ref's tip.
    /// Against the tip, a branch cut before R11 merged has no record, and
    /// the step went red telling its author to restore a block they never
    /// touched. Fix round 4: the published ref is the marker a green gate on
    /// `main` moves.
    #[test]
    fn the_facts_record_is_compared_with_the_copy_the_branch_inherited() {
        let v1 = "version 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        let repo = ScratchRepo::new("rdex-facts-inherited");
        repo.write("a.txt", "a");
        repo.commit("base");
        repo.git(&["branch", "stale"]);
        let unmarked = check_facts_record(&repo.path)
            .expect("no marker yet is not a refusal: nothing was published through it");
        assert!(
            unmarked.contains("origin/main: ref absent")
                && unmarked.contains("refs/facts/published: ref absent"),
            "{unmarked}"
        );
        repo.write(FACTS_RECORD_FILE, v1);
        repo.commit("the record");
        green_gate(&repo);

        let on_main = check_facts_record(&repo.path).expect("main's own record extends itself");
        assert!(
            on_main.contains("origin/main: ref absent")
                && on_main.contains("refs/facts/published: extended"),
            "{on_main}"
        );

        repo.git(&["checkout", "-q", "stale"]);
        let stale = check_facts_record(&repo.path)
            .expect("a branch cut before the record existed inherited none, and is not red");
        assert!(
            stale.contains("refs/facts/published: no record at the merge base"),
            "{stale}"
        );

        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["checkout", "-q", "-b", "edits"]);
        repo.write(FACTS_RECORD_FILE, &v1.replace("a::Alpha", "a::Gamma"));
        let edited = check_facts_record(&repo.path)
            .expect_err("a branch that edits the block it inherited is red");
        assert!(edited.contains("line 3"), "{edited}");
        repo.commit("edit the published block");
        check_facts_record(&repo.path).expect_err("committed, it is still red");

        repo.write(
            FACTS_RECORD_FILE,
            &format!("{v1}version 2 additive 2026-09-25\nbaseline: 1111\n+ a::Beta\n"),
        );
        check_facts_record(&repo.path).expect("an appended block is green");

        // A clone with neither origin/main nor main measures nothing, and
        // says so as a red, marker or not.
        repo.git(&["branch", "-m", "main", "trunk"]);
        let neither = check_facts_record(&repo.path)
            .expect_err("with neither origin/main nor main there is nothing to compare with");
        assert!(
            neither.contains("neither origin/main nor main"),
            "{neither}"
        );
    }

    /// R11 fix round 4: the controller's merge cycle. `main` is
    /// fast-forwarded to a task, the probe fails, `main` is reset back, the
    /// task adds a fix commit **on top** of the commit that was reset away,
    /// and `main` is fast-forwarded again. The reset-away commit is back in
    /// `HEAD`'s history and its copy of the record was never published (no
    /// green gate on `main` held it), so the fix that rewrote it is green.
    /// The fix round 3 design (every copy in `main`'s reflog) was red here,
    /// and stayed red for the reflog's 90 days. Then the gate is green, the
    /// marker moves, and an edit committed on `main` after that is red.
    #[test]
    fn the_probe_reset_fix_on_top_cycle_is_green() {
        let v1 = "version 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        let repo = ScratchRepo::new("rdex-facts-probe-cycle");
        repo.write("a.txt", "a");
        let base = repo.commit("base");
        green_gate(&repo);
        repo.git(&["checkout", "-q", "-b", "task"]);
        repo.write(FACTS_RECORD_FILE, v1);
        repo.commit("the task creates the record");
        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["merge", "-q", "--ff-only", "task"]);
        // The probe on main is red: the marker stays, main goes back.
        repo.git(&["reset", "-q", "--hard", &base]);
        repo.git(&["checkout", "-q", "task"]);
        let fixed = v1.replace("a::Alpha", "a::Gamma");
        repo.write(FACTS_RECORD_FILE, &fixed);
        repo.commit("the fix round rewrites version 1, on top");
        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["merge", "-q", "--ff-only", "task"]);
        let cycle = check_facts_record(&repo.path).expect(
            "a record main held only between a fast-forward and a reset was never published",
        );
        assert!(
            cycle.contains("origin/main: ref absent")
                && cycle.contains(&format!(
                    "refs/facts/published: no record at the merge base {}",
                    &base[..SEMVER_BASELINE_ABBREV]
                )),
            "{cycle}"
        );

        // The merge gate is green: what main holds is published.
        let moved = green_gate(&repo);
        assert!(moved.contains(&format!("moved {base} -> ")), "{moved}");
        repo.write(FACTS_RECORD_FILE, &fixed.replace("a::Gamma", "a::Delta"));
        repo.commit("a later task edits version 1 in place, on main");
        let red = check_facts_record(&repo.path)
            .expect_err("an edit of a block a green gate on main published is red");
        assert!(
            red.contains("line 3")
                && red.contains("does not extend its copy on refs/facts/published"),
            "{red}"
        );
    }

    /// R11 fix round 4: an edit committed on `main` **before** a green gate
    /// published it is not yet final (the docs say so: VectRE pins at or
    /// behind the marker), so it is green; the same edit after the marker
    /// moved is red, naming the marker. A history with no common ancestor
    /// with the marker is named, not an empty `failed:`.
    #[test]
    fn an_edit_on_main_past_the_marker_is_not_final_and_one_behind_it_is_red() {
        let v1 = "version 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        let repo = ScratchRepo::new("rdex-facts-on-main");
        repo.write("a.txt", "a");
        repo.commit("base");
        green_gate(&repo);
        repo.write(FACTS_RECORD_FILE, v1);
        repo.commit("a record on main, not yet gated");
        repo.write(FACTS_RECORD_FILE, &v1.replace("a::Alpha", "a::Gamma"));
        repo.commit("rewritten before any green gate");
        check_facts_record(&repo.path).expect("past the marker nothing is final yet");
        green_gate(&repo);
        repo.write(FACTS_RECORD_FILE, v1);
        repo.commit("an edit after the green gate");
        let red = check_facts_record(&repo.path)
            .expect_err("an edit of what the marker published is red");
        assert!(
            red.contains("line 3") && red.contains(FACTS_MARKER_REF),
            "{red}"
        );

        repo.git(&["checkout", "-q", "--orphan", "lone"]);
        repo.commit("an unrelated root");
        let lone = check_facts_record(&repo.path).expect_err("no merge base, no comparison");
        assert!(
            lone.contains("no common ancestor with refs/facts/published")
                && lone.contains("git fetch --unshallow"),
            "{lone}"
        );
    }

    /// R11 fix round 4: a branch **behind** the marker is held to the copy
    /// at its merge base with it — its own `HEAD` — not to blocks the marker
    /// published after the branch forked; an edit of a block it did inherit
    /// is still red.
    #[test]
    fn a_branch_behind_the_marker_is_held_to_its_merge_base_with_it() {
        let v1 = "version 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        let v2 = format!("{v1}version 2 additive 2026-09-25\nbaseline: 1111\n+ a::Beta\n");
        let repo = ScratchRepo::new("rdex-facts-behind");
        repo.write(FACTS_RECORD_FILE, v1);
        let first = repo.commit("version 1");
        repo.write(FACTS_RECORD_FILE, &v2);
        repo.commit("version 2");
        green_gate(&repo);
        repo.git(&["checkout", "-q", "-b", "behind", &first]);
        let behind = check_facts_record(&repo.path)
            .expect("a branch without version 2 is not told to restore it");
        assert!(
            behind.contains(&format!(
                "refs/facts/published: extended (merge base {})",
                &first[..SEMVER_BASELINE_ABBREV]
            )),
            "{behind}"
        );
        repo.write(FACTS_RECORD_FILE, &v1.replace("a::Alpha", "a::Gamma"));
        repo.commit("edits the version 1 it inherited");
        let red = check_facts_record(&repo.path).expect_err("version 1 was published to it");
        assert!(
            red.contains("line 3") && red.contains(&first[..SEMVER_BASELINE_ABBREV]),
            "{red}"
        );
    }

    /// R11 fix round 4: the marker moves by a green gate on `main` only, and
    /// only forward. Each refusal leaves it where it was and says why.
    #[test]
    fn the_marker_moves_forward_only_and_only_from_a_green_gate_on_main() {
        let repo = ScratchRepo::new("rdex-facts-marker");
        repo.write("a.txt", "a");
        let base = repo.commit("base");
        let created = green_gate(&repo);
        assert!(created.contains(&format!("created at {base}")), "{created}");
        assert_eq!(marker(&repo), base);
        let again = green_gate(&repo);
        assert!(again.contains(&format!("already at {base}")), "{again}");

        // A green gate on a task branch publishes nothing.
        repo.git(&["checkout", "-q", "-b", "task"]);
        repo.write("a.txt", "b");
        let task = repo.commit("task");
        let off_main = green_gate(&repo);
        assert!(
            off_main.contains("not moved") && off_main.contains("refs/heads/task"),
            "{off_main}"
        );
        assert_eq!(marker(&repo), base);
        repo.git(&["checkout", "-q", "--detach", &task]);
        let detached = green_gate(&repo);
        assert!(detached.contains("a detached HEAD"), "{detached}");
        assert_eq!(marker(&repo), base);

        // On main: HEAD that moved mid-run, or a working tree that is not
        // HEAD, is not the commit that was gated.
        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["merge", "-q", "--ff-only", "task"]);
        let moved_mid_run = advance_facts_marker(&repo.path, Some(&base)).unwrap().line;
        assert!(
            moved_mid_run.contains("HEAD moved during the run"),
            "{moved_mid_run}"
        );
        let unread = advance_facts_marker(&repo.path, None).unwrap().line;
        assert!(unread.contains("not moved"), "{unread}");
        repo.write("a.txt", "dirty");
        let dirty = green_gate(&repo);
        assert!(dirty.contains("tracked files differ"), "{dirty}");
        assert_eq!(marker(&repo), base);
        repo.git(&["checkout", "--", "a.txt"]);

        let forward = green_gate(&repo);
        assert!(
            forward.contains(&format!("moved {base} -> {task}")),
            "{forward}"
        );
        assert_eq!(marker(&repo), task);

        // Backward (main reset behind the marker) and sideways (main
        // rewritten) are refused; the override is `git update-ref`.
        repo.git(&["reset", "-q", "--hard", &base]);
        let backward = green_gate(&repo);
        assert!(
            backward.contains("not an ancestor")
                && backward.contains("git update-ref refs/facts/published <commit>"),
            "{backward}"
        );
        assert_eq!(marker(&repo), task);
        repo.write("a.txt", "c");
        repo.commit("a rewrite of main");
        green_gate(&repo);
        assert_eq!(marker(&repo), task);
        repo.git(&["update-ref", FACTS_MARKER_REF, &base]);
        let after_override = green_gate(&repo);
        assert!(
            after_override.contains(&format!("moved {base} -> ")),
            "{after_override}"
        );
    }

    /// R11 fix round 5: the pass line itself ends with what the facts marker
    /// did, so a marker stranded behind a reset of `main` is in the one line
    /// people read, not only on the stderr line above it.
    #[test]
    fn the_gate_pass_line_ends_with_the_facts_marker_state() {
        let repo = ScratchRepo::new("rdex-facts-pass-line");
        repo.write("a.txt", "a");
        let base = repo.commit("base");
        let prefix = "gate: all 6 steps passed in 1.0s (tree 0000000000000abc, 1 .rs + 1 data files, unchanged across the run), ";
        assert_eq!(
            green_gate_pass_line(&repo),
            format!("{prefix}facts marker created at {}", &base[..12])
        );
        assert_eq!(
            green_gate_pass_line(&repo),
            format!("{prefix}facts marker already at {}", &base[..12])
        );
        repo.write("a.txt", "b");
        let next = repo.commit("next");
        assert_eq!(
            green_gate_pass_line(&repo),
            format!("{prefix}facts marker moved to {}", &next[..12])
        );
        // main reset behind the marker: stranded, and the pass line says so.
        repo.git(&["reset", "-q", "--hard", &base]);
        assert_eq!(
            green_gate_pass_line(&repo),
            format!(
                "{prefix}facts marker not moved: stranded at {}, not an ancestor of HEAD (`git update-ref refs/facts/published <commit>`)",
                &next[..12]
            )
        );
        repo.git(&["checkout", "-q", "-b", "task"]);
        assert_eq!(
            green_gate_pass_line(&repo),
            format!("{prefix}facts marker not moved: HEAD is refs/heads/task, not main")
        );
    }

    /// R11 fix round 4: a red gate, or a green one whose tree moved, never
    /// moves the marker. `run_gate` calls `advance_facts_marker` exactly
    /// once, inside the arm that has proved every step passed and the tree
    /// unchanged; every red returns before the loop ends, so none reaches it.
    #[test]
    fn only_a_green_gate_with_an_unchanged_tree_moves_the_marker() {
        let source = include_str!("main.rs");
        let call = "advance_facts_marker(&workspace, head_at_start.as_deref())";
        let non_test = source
            .split_once("\n#[cfg(test)]\nmod tests")
            .expect("the tests module")
            .0;
        assert_eq!(non_test.matches(call).count(), 1, "one call site");
        let gate = source
            .split_once("fn run_gate() -> ExitCode {")
            .expect("run_gate exists")
            .1
            .split_once("\nfn main() -> ExitCode {")
            .expect("main follows run_gate")
            .0;
        let (before_the_arm, arm) = gate
            .split_once("(Some(was), Ok(now)) if was.same_as(&now) => {")
            .expect("the green arm");
        assert!(!before_the_arm.contains(call), "not in the steps' loop");
        let arm = arm
            .split_once("(Some(was), Ok(now)) => {")
            .expect("the tree-moved arm follows")
            .0;
        assert!(arm.contains(call), "in the green, unchanged-tree arm");
    }

    /// R11 fix round 2: an edit of the baseline file that leaves the hash it
    /// names alone (a comment, say) is not a move, `breaking:` line or not.
    #[test]
    fn a_declared_move_that_keeps_the_hash_declares_nothing() {
        let repo = ScratchRepo::new("rdex-baseline-same-hash");
        repo.write("a.txt", "a");
        let base = repo.commit("base");
        repo.write(SEMVER_BASELINE_FILE, &format!("{base}\n"));
        repo.commit("create the baseline file");
        repo.write(SEMVER_BASELINE_FILE, &format!("{base}\n# a comment\n"));
        let nudge = repo.commit("rdex: break\n\nbreaking: X re-typed; VectRE does not use it");
        let moved = baseline_moved(&repo.path, &base[..SEMVER_BASELINE_ABBREV]).unwrap();
        let red = api_reference(&base[..SEMVER_BASELINE_ABBREV], &moved, &nudge)
            .expect_err("a comment-only edit declares nothing");
        assert!(
            red.contains("declares nothing") && red.contains(&nudge[..SEMVER_BASELINE_ABBREV]),
            "{red}"
        );
        // The file moved to a new hash, declared: accepted.
        let parent = repo.git(&["rev-parse", "HEAD"]);
        repo.write(SEMVER_BASELINE_FILE, &format!("{parent}\n"));
        repo.commit("rdex: break again\n\nbreaking: Y re-typed; VectRE does not use it");
        let moved = baseline_moved(&repo.path, &base[..SEMVER_BASELINE_ABBREV]).unwrap();
        let red = api_reference(
            &base[..SEMVER_BASELINE_ABBREV],
            &moved,
            &repo.git(&["rev-parse", "HEAD"]),
        )
        .expect_err("the earlier comment-only move is still in the range");
        assert!(red.contains(&nudge[..SEMVER_BASELINE_ABBREV]), "{red}");
        let moved = baseline_moved(&repo.path, &nudge[..SEMVER_BASELINE_ABBREV]).unwrap();
        api_reference(
            &parent[..SEMVER_BASELINE_ABBREV],
            &moved,
            &repo.git(&["rev-parse", "HEAD"]),
        )
        .expect("a move to a new hash with a `breaking:` line is a declaration");
    }

    /// Task R11, fix round 1: the `api` step's guard on `rdex/facts.recorded`,
    /// on synthetic pairs — a record that appends is green, one that edits
    /// or drops a published line is red and says on which line.
    #[test]
    fn a_facts_record_that_edits_a_published_block_is_red_and_one_that_appends_is_green() {
        let published = "# history\nversion 1 additive 2026-09-24\nbaseline: 1111\n+ a::Alpha\n";
        facts_record_extends(published, published, "main").expect("the same record extends itself");
        let appended =
            format!("{published}version 2 additive 2026-09-25\nbaseline: 1111\n+ a::Beta\n");
        facts_record_extends(published, &appended, "main").expect("an appended block extends it");
        let crlf = appended.replace('\n', "\r\n");
        facts_record_extends(published, &crlf, "main")
            .expect("CRLF in the checkout is not an edit");
        let commented = format!("{published}\n# a note\n{}", &appended[published.len()..]);
        facts_record_extends(published, &commented, "main")
            .expect("a comment before the new block is fine");
        // The case a byte prefix alone lets through: a line added to the last
        // published block, after every published byte.
        let extended = published.replace("+ a::Alpha\n", "+ a::Alpha\n+ a::Beta\n");
        let e = facts_record_extends(published, &extended, "main")
            .expect_err("the last published block is closed");
        assert!(e.contains("adds `+ a::Beta` to the last block"), "{e}");
        let in_place = published.replace("+ a::Alpha", "+ a::Gamma");
        let e = facts_record_extends(published, &in_place, "origin/main")
            .expect_err("an edited block is red");
        assert!(e.contains("on origin/main") && e.contains("line 4"), "{e}");
        let renumbered = published.replace("version 1 additive", "version 1 breaking: x");
        let e = facts_record_extends(published, &renumbered, "main")
            .expect_err("an edited header is red");
        assert!(e.contains("line 2"), "{e}");
        let truncated = &published[..published.len() - 3];
        let e =
            facts_record_extends(published, truncated, "main").expect_err("a dropped line is red");
        assert!(e.contains("line 4"), "{e}");
        let e = facts_record_extends(published, "", "main").expect_err("a deleted record is red");
        assert!(e.contains("line 1"), "{e}");
    }

    #[test]
    fn cargo_test_summary_adds_up_across_binaries() {
        let log = concat!(
            "test result: ok. 12 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out\n",
            "test result: ok. 40 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
        );
        let s = parse_cargo_test_summary(log);
        assert_eq!(s.binaries, 2, "{s:?}");
        assert_eq!(s.passed, 52, "{s:?}");
        assert_eq!(s.failed, 0, "{s:?}");
        assert_eq!(s.ignored, 3, "{s:?}");
        assert_eq!(
            s.render(),
            "test-summary: 2 binaries, 52 passed, 0 failed, 3 ignored"
        );
    }

    #[test]
    fn cargo_test_summary_is_empty_when_cargo_printed_no_result_lines() {
        let s = parse_cargo_test_summary("clippy check finished\n");
        assert_eq!(s, CargoTestSummary::default());
    }

    #[test]
    fn the_gate_test_step_is_the_one_that_gets_a_summary() {
        assert!(
            GATE.iter().any(|step| step.name == "test"),
            "the tee/summary path keys off step.name == \"test\""
        );
        assert_eq!(
            GATE.iter().filter(|step| step.name == "test").count(),
            1,
            "exactly one test step, or the summary would double-count"
        );
    }

    /// The case the whole pre-flight exists for: an x86-64 Windows box that
    /// simply has no AVX. Everything compiles, everything runs, and the 256-bit
    /// comparisons quietly do not happen.
    #[test]
    fn a_host_without_avx_is_refused_and_told_why() {
        let err = preflight(HostFacts {
            avx: false,
            ..CAPABLE
        })
        .expect_err("no AVX must not pass the gate's pre-flight");
        assert!(err.contains("no AVX"), "{err}");
        assert!(err.contains("REMU64_REQUIRE_AVX=1"), "{err}");
        assert!(
            err.contains("--no-verify"),
            "the refusal must name the deliberate bypass: {err}"
        );
    }

    /// The same failure one stage further out: a host where the excursion has
    /// nowhere to jump. It cannot be produced by `detect` on this machine, which
    /// is exactly why `preflight` takes its facts as an argument.
    #[test]
    fn a_host_without_compatibility_mode_is_refused_and_told_why() {
        let err = preflight(HostFacts {
            mode32: false,
            ..CAPABLE
        })
        .expect_err("no 32-bit code segment must not pass the gate's pre-flight");
        assert!(err.contains("no compatibility mode"), "{err}");
        assert!(err.contains("REMU64_REQUIRE_MODE32=1"), "{err}");
    }

    #[test]
    fn a_non_windows_host_is_refused_and_told_what_vanishes() {
        let err = preflight(HostFacts {
            windows: false,
            ..CAPABLE
        })
        .expect_err("the oracle does not exist off Windows");
        assert!(err.contains("not Windows"), "{err}");
        assert!(err.contains("differential"), "{err}");
    }

    #[test]
    fn a_non_x86_host_is_refused() {
        let err = preflight(HostFacts {
            x86_64: false,
            ..CAPABLE
        })
        .expect_err("there is no host oracle on another architecture");
        assert!(err.contains("not x86-64"), "{err}");
    }

    /// Every missing capability is reported at once. Being told "no AVX", then
    /// after a fix "also not x86-64", is the worst version of this message.
    #[test]
    fn every_missing_capability_is_named_in_one_message() {
        let err = preflight(HostFacts {
            windows: false,
            x86_64: false,
            avx: false,
            mode32: false,
            semver_checks: false,
            pefile: false,
            missing_pdbs: vec!["wntdll.pdb".to_string()],
            unreadable_pdb_keys: vec!["C:/nowhere.dll: cannot be read".to_string()],
            verified_pdbs: 0,
            symbol_roots: Vec::new(),
            published_ref: false,
            metadata_problems: vec!["wdk.nupkg is missing from D:\\nowhere".to_string()],
            verified_metadata: 0,
            metadata_root: "D:\\nowhere".to_string(),
        })
        .expect_err("nothing about this host can run the oracle");
        assert!(err.contains("the symbol store lacks"), "{err}");
        assert!(
            err.contains("the Windows metadata store D:\\nowhere is not the pinned one"),
            "{err}"
        );
        assert!(err.contains("whose PDB key could not be read"), "{err}");
        assert!(err.contains("not Windows"), "{err}");
        assert!(err.contains("not x86-64"), "{err}");
        assert!(err.contains("no AVX"), "{err}");
        assert!(err.contains("no compatibility mode"), "{err}");
        assert!(err.contains("no cargo-semver-checks"), "{err}");
        assert!(err.contains("no pefile"), "{err}");
        assert!(err.contains("neither origin/main nor main"), "{err}");
    }

    /// R11 fix round 3: a clone with neither `origin/main` nor `main` is
    /// refused at `[1/6]`, not at the `api` step twenty minutes in.
    #[test]
    fn a_clone_without_main_is_refused_at_preflight() {
        let err = preflight(HostFacts {
            published_ref: false,
            ..CAPABLE
        })
        .expect_err("nothing to hold rdex/facts.recorded to must not pass the pre-flight");
        assert!(err.contains("neither origin/main nor main"), "{err}");
        assert!(err.contains("git fetch origin main:main"), "{err}");
        assert!(err.contains("does not skip"), "{err}");
    }

    /// Wave 6 task 4 (fix round 1, M2): a host without `pefile` cannot run
    /// the provenance oracle's pefile legs, and the answer is a refusal at
    /// the pre-flight naming the package, the pinned version and the install
    /// line — never a red twenty minutes later at step 5.
    #[test]
    fn a_host_without_pefile_is_refused_and_told_how_to_install_it() {
        let err = preflight(HostFacts {
            pefile: false,
            ..CAPABLE
        })
        .expect_err("no pefile must not pass the gate's pre-flight");
        assert!(err.contains("no pefile"), "{err}");
        assert!(err.contains("pip install pefile==2024.8.26"), "{err}");
        assert!(err.contains("does not skip"), "{err}");
    }

    /// Wave 6: a host without `cargo-semver-checks` cannot run the `api`
    /// step, and the answer is a refusal at the pre-flight naming the tool
    /// and the install command — never a skipped step under a green run.
    #[test]
    fn a_host_without_semver_checks_is_refused_and_told_how_to_install_it() {
        let err = preflight(HostFacts {
            semver_checks: false,
            ..CAPABLE
        })
        .expect_err("no cargo-semver-checks must not pass the gate's pre-flight");
        assert!(err.contains("no cargo-semver-checks"), "{err}");
        assert!(
            err.contains("cargo install cargo-semver-checks --locked"),
            "{err}"
        );
        assert!(err.contains("does not skip"), "{err}");
    }

    /// The gate's shape is the requirement, not an implementation detail, so it
    /// is pinned here rather than left to whoever next edits the list.
    #[test]
    fn the_gate_runs_the_documented_steps_in_order() {
        let names: Vec<&str> = GATE.iter().map(|step| step.name).collect();
        assert_eq!(names, vec!["fmt", "clippy", "clippy-no-pdb", "test", "api"]);
    }

    /// The pass line's "all N steps" is `GATE.len() + 1` (the pre-flight),
    /// and since wave 6 that is six. Pinned so the prose that quotes it —
    /// CLAUDE.md, docs/VECTRE-HANDOFF.md section 5 — has a number to be held
    /// to.
    #[test]
    fn the_gate_has_six_steps_counting_the_preflight() {
        assert_eq!(GATE.len() + 1, 6);
    }

    /// The feature-configuration step builds the three shapes nothing else
    /// does: no `pdb`, no `rayon`, and `serde` on.
    #[test]
    fn the_feature_step_builds_no_default_features_with_serde() {
        let step = step("clippy-no-pdb");
        assert!(
            step.args.contains(&"--no-default-features"),
            "{:?}",
            step.args
        );
        let features = step
            .args
            .iter()
            .position(|a| *a == "--features")
            .map(|at| step.args[at + 1]);
        assert_eq!(features, Some("serde"), "{:?}", step.args);
    }

    /// Fix round 1 of wave 6 task 5 (L9): the feature step does not only
    /// lint the no-rayon shape, it runs the test binary whose pins are only
    /// meaningful in that shape — the anomaly list's order equal with and
    /// without rayon, and the serde round trip — so "pinned both ways" is
    /// something the gate checks rather than something a report says.
    #[test]
    fn the_feature_step_runs_the_no_rayon_output_pins_after_linting() {
        let step = step("clippy-no-pdb");
        assert_eq!(step.then.len(), 2, "{:?}", step.then);
        let then = step.then[0];
        assert_eq!(then[0], "test");
        assert!(then.contains(&"--no-default-features"), "{then:?}");
        let features = then
            .iter()
            .position(|a| *a == "--features")
            .map(|at| then[at + 1]);
        assert_eq!(features, Some("serde"), "{then:?}");
        let binary = then
            .iter()
            .position(|a| *a == "--test")
            .map(|at| then[at + 1]);
        assert_eq!(binary, Some("pe_anomalies_test"), "{then:?}");
        // Task R7 fix round 1 (M1): the function map's serde read runs here.
        assert!(
            then.windows(2)
                .any(|w| w == ["--test", "function_map_test"]),
            "{then:?}"
        );
        assert!(
            describe(step).contains(
                " && cargo test -p rdex --no-default-features --features serde --test pe_anomalies_test --test function_map_test && "
            ),
            "{}",
            describe(step)
        );
        // No other step has a follow-up: this is the one step that proves
        // the shapes the workspace build hides, in three commands.
        for other in GATE.iter().filter(|s| s.name != "clippy-no-pdb") {
            assert!(other.then.is_empty(), "{} has a follow-up", other.name);
        }
    }

    /// Task DEPS, fix round 1: the feature step also lints `remu64` on its
    /// own, because that is the only command in the gate that builds
    /// remu64's minimal `iced-x86` feature set rather than the defaults
    /// every other crate and the dev-dependency turn back on. It is `--lib`
    /// (so no dev-dependency is activated), has no `--all-targets` and no
    /// `--features`, and it comes last, after the rdex pins.
    #[test]
    fn the_feature_step_lints_remu64_alone_on_its_own_feature_set() {
        let step = step("clippy-no-pdb");
        let last = *step.then.last().expect("the step has follow-ups");
        assert_eq!(
            last,
            &["clippy", "-p", "remu64", "--lib", "--", "-D", "warnings"],
            "{last:?}"
        );
        assert!(!last.contains(&"--all-targets"), "{last:?}");
        assert!(!last.contains(&"--workspace"), "{last:?}");
        assert!(
            describe(step).ends_with(" && cargo clippy -p remu64 --lib -- -D warnings"),
            "{}",
            describe(step)
        );
        assert!(step.proves.contains("no clap"), "{}", step.proves);
        assert!(step.proves.contains("iced-x86"), "{}", step.proves);
    }

    // -----------------------------------------------------------------
    // The `api` step (wave 6, task 0)
    // -----------------------------------------------------------------

    /// The step is `cargo semver-checks check-release -p rdex --baseline-rev
    /// <hash>`, the hash appended at run time from the baseline file.
    #[test]
    fn the_api_step_is_semver_checks_against_the_baseline_file() {
        let api = step("api");
        assert_eq!(api.args, &["semver-checks", "check-release"]);
        assert_eq!(API_PACKAGES, &["rdex", "remu64"]);
        assert!(api.env.is_empty());
        assert_eq!(
            GATE.last().map(|s| s.name),
            Some("api"),
            "the api step runs last: a broken API is a finding to read after the suite, not instead of it"
        );
    }

    /// The baseline file in this tree parses and names a commit in this
    /// repository's history — `--baseline-rev` on a hash git cannot check
    /// out fails inside cargo-semver-checks with a message about cloning,
    /// which is not the message anyone should have to decode.
    #[test]
    fn the_checked_in_baseline_names_an_ancestor_of_head() {
        let workspace = workspace_root();
        let baseline = read_semver_baseline(&workspace)
            .unwrap_or_else(|why| panic!("{SEMVER_BASELINE_FILE}: {why}"));
        let status = Command::new("git")
            .arg("-C")
            .arg(&workspace)
            .args(["merge-base", "--is-ancestor", &baseline, "HEAD"])
            .status()
            .expect("git runs");
        assert!(
            status.success(),
            "{SEMVER_BASELINE_FILE} names {baseline}, which is not an ancestor of HEAD; the api step would compare against a commit this branch never had"
        );
    }

    #[test]
    fn a_baseline_file_is_one_hash_and_comments() {
        assert_eq!(
            parse_semver_baseline("# the baseline\ncf5178a2d02742de54a344aaf889362b04fc8eaf\n")
                .unwrap(),
            "cf5178a2d027",
            "abbreviated to SEMVER_BASELINE_ABBREV digits for the command line"
        );
        // R11 fix round 2: the full hash only. `rdex/facts.recorded` records
        // the baseline each block was written against and compares it by
        // equality, so an abbreviation here would make the two files name
        // one commit two ways.
        assert!(
            parse_semver_baseline("cf5178a\n")
                .unwrap_err()
                .contains("not a full 40-digit"),
            "an abbreviated hash is refused"
        );
        assert!(
            parse_semver_baseline("# nothing\n")
                .unwrap_err()
                .contains("names no commit")
        );
        assert!(
            parse_semver_baseline("main\n")
                .unwrap_err()
                .contains("not a full 40-digit")
        );
        assert!(
            parse_semver_baseline("cf51\n").is_err(),
            "too short to be a hash"
        );
    }

    #[test]
    fn a_breaking_line_is_a_line_that_starts_with_the_word() {
        assert!(message_has_breaking_line(
            "rdex: re-type ModuleHit\n\nbreaking: ModuleHit gained a field; VectRE does not use it (grep on 2026-09-18)\n"
        ));
        assert!(message_has_breaking_line(
            "  breaking: indented still counts\n"
        ));
        assert!(!message_has_breaking_line(
            "this is not breaking: the word is mid-line\n"
        ));
        assert!(!message_has_breaking_line("nothing here\n"));
    }

    /// Every branch of the rule, from the two pure functions.
    #[test]
    fn the_api_verdict_is_green_when_compatible_or_declared_and_red_otherwise() {
        let b = "cf5178a2d027";
        let a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let c = "cccccccccccccccccccccccccccccccccccccccc";
        let mv = |commit: &str, declared: bool| BaselineMove {
            commit: commit.into(),
            declared,
            keeps_hash: false,
        };
        let no = BaselineMoved::No;
        let declared_head = BaselineMoved::Committed(vec![mv(a, true)]);
        let mixed = BaselineMoved::Committed(vec![mv(a, true), mv(c, false)]);

        // git alone decides these two.
        let in_tree = api_reference(b, &BaselineMoved::InWorkingTree, a).unwrap_err();
        assert!(
            in_tree.contains("modified in the working tree"),
            "{in_tree}"
        );
        assert!(
            in_tree.contains("Commit the move with a `breaking:` line"),
            "{in_tree}"
        );
        let undeclared = api_reference(b, &mixed, c).unwrap_err();
        assert!(
            undeclared.contains("1 of the 2 commit(s)") && undeclared.contains(&c[..12]),
            "{undeclared}"
        );
        assert!(
            !undeclared.contains(&format!("{}, {}", &a[..12], &c[..12])),
            "{undeclared}"
        );

        // The reference: the file when nothing moved or HEAD is the last
        // mover; the last mover when HEAD is later than it (R1).
        let plain = api_reference(b, &no, c).unwrap();
        assert_eq!(
            plain,
            ApiReference::Baseline {
                rev: b.into(),
                movers: vec![]
            }
        );
        let at_mover = api_reference(b, &declared_head, a).unwrap();
        assert_eq!(
            at_mover,
            ApiReference::Baseline {
                rev: b.into(),
                movers: vec![a[..12].into()]
            }
        );
        let after_mover = api_reference(b, &declared_head, c).unwrap();
        assert_eq!(
            after_mover,
            ApiReference::LastMove {
                rev: a[..12].into()
            }
        );

        // Verdicts.
        for reference in [&plain, &at_mover, &after_mover] {
            assert!(api_verdict("rdex", SemverOutcome::Compatible, reference).is_ok());
        }
        let green = api_verdict("rdex", SemverOutcome::Breaking, &at_mover).unwrap();
        assert!(
            green.contains("declared")
                && green.contains(&a[..12])
                && green.contains("HEAD is the last"),
            "{green}"
        );
        let broke = api_verdict("rdex", SemverOutcome::Breaking, &plain).unwrap_err();
        assert!(
            broke.contains(SEMVER_BASELINE_FILE) && broke.contains("did not move"),
            "{broke}"
        );
        assert!(broke.contains("VECTRE-HANDOFF"), "{broke}");
        let again = api_verdict("remu64", SemverOutcome::Breaking, &after_mover).unwrap_err();
        assert!(
            again.starts_with("remu64's public API breaks against"),
            "{again}"
        );
        assert!(
            again.contains(&a[..12]) && again.contains("second break after a declared one"),
            "{again}"
        );
    }

    /// The `Summary` line is the measurement; its absence is not a verdict.
    #[test]
    fn the_semver_summary_is_read_and_its_absence_is_no_measurement() {
        assert_eq!(
            parse_semver_summary(
                "    Checked [0.06s] 196 checks\n     Summary no semver update required\n    Finished [63s] rdex\n"
            ),
            Ok(SemverOutcome::Compatible)
        );
        assert_eq!(
            parse_semver_summary(
                "--- failure function_missing ---\n     Summary semver requires new major version: 3 major and 0 minor checks failed\n"
            ),
            Ok(SemverOutcome::Breaking)
        );
        assert_eq!(
            parse_semver_summary(
                "     Summary semver requires new minor version: 0 major and 1 minor checks failed\n"
            ),
            Ok(SemverOutcome::Compatible)
        );
        let crash = parse_semver_summary(
            "     Cloning deadbeefdead\nerror: failed to clone: revision not found\n",
        )
        .unwrap_err();
        assert!(crash.contains("nothing was measured"), "{crash}");
        assert!(crash.contains("no `Summary` line"), "{crash}");
        let unknown = parse_semver_summary("     Summary something new\n").unwrap_err();
        assert!(unknown.contains("nothing was measured"), "{unknown}");
    }

    #[test]
    fn baseline_moves_are_parsed_from_the_log_records() {
        assert_eq!(parse_baseline_moves(""), BaselineMoved::No);
        let log = "abc1234abc1234abc1234abc1234abc1234abc12\0rdex: break ModuleHit\n\nbreaking: ModuleHit re-typed\n\x01\ndef5678def5678def5678def5678def5678def56\0docs: advance the baseline\n\x01\n";
        assert_eq!(
            parse_baseline_moves(log),
            BaselineMoved::Committed(vec![
                BaselineMove {
                    commit: "abc1234abc1234abc1234abc1234abc1234abc12".into(),
                    declared: true,
                    keeps_hash: false
                },
                BaselineMove {
                    commit: "def5678def5678def5678def5678def5678def56".into(),
                    declared: false,
                    keeps_hash: false
                },
            ])
        );
    }

    /// Git on a scratch repository, both ways: a committed move without a
    /// `breaking:` line is `Committed[undeclared]`, one with it is
    /// `Committed[declared]`, an uncommitted edit is `InWorkingTree`, and the
    /// commit that *created* the file is not a move.
    #[test]
    fn baseline_moved_reads_every_commit_that_modified_the_file_since_the_baseline() {
        let repo = std::env::temp_dir().join(format!("rdex-baseline-moved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(repo.join("rdex")).expect("scratch repo");
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .output()
                .expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@t"]);
        git(&["config", "user.name", "t"]);
        git(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.join("a.txt"), "a").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let base = git(&["rev-parse", "HEAD"]);
        std::fs::write(repo.join(SEMVER_BASELINE_FILE), format!("{base}\n")).unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "create the baseline file"]);
        assert_eq!(
            baseline_moved(&repo, &base).unwrap(),
            BaselineMoved::No,
            "creating the file is not a move"
        );
        std::fs::write(
            repo.join(SEMVER_BASELINE_FILE),
            format!("{base}\n# edited\n"),
        )
        .unwrap();
        assert_eq!(
            baseline_moved(&repo, &base).unwrap(),
            BaselineMoved::InWorkingTree
        );
        git(&["commit", "-q", "-am", "move without the line"]);
        let undeclared = git(&["rev-parse", "HEAD"]);
        assert_eq!(
            baseline_moved(&repo, &base).unwrap(),
            BaselineMoved::Committed(vec![BaselineMove {
                commit: undeclared.clone(),
                declared: false,
                keeps_hash: true
            }])
        );
        std::fs::write(
            repo.join(SEMVER_BASELINE_FILE),
            format!("{base}\n# edited twice\n"),
        )
        .unwrap();
        git(&[
            "commit",
            "-q",
            "-am",
            "rdex: break\n\nbreaking: X re-typed; VectRE does not use it",
        ]);
        let declared = git(&["rev-parse", "HEAD"]);
        assert_eq!(
            baseline_moved(&repo, &base).unwrap(),
            BaselineMoved::Committed(vec![
                BaselineMove {
                    commit: undeclared,
                    declared: false,
                    keeps_hash: true
                },
                BaselineMove {
                    commit: declared,
                    declared: true,
                    keeps_hash: true
                },
            ])
        );
        let _ = std::fs::remove_dir_all(&repo);
    }

    /// A detached scratch worktree of `HEAD` under the system temp directory,
    /// named per process, removed on drop — assertion failures included, so a
    /// red leaves no worktree registered in the repository and no hundreds of
    /// megabytes in TEMP (fix round 2, R2). Under TEMP and not `target/`: a
    /// worktree under a worktree under `target/` put `link.exe` past
    /// MAX_PATH (measured, exit 1104).
    struct ScratchWorktree {
        workspace: PathBuf,
        path: PathBuf,
    }

    impl ScratchWorktree {
        fn of_head(workspace: &Path) -> ScratchWorktree {
            let path =
                std::env::temp_dir().join(format!("rdex-api-injection-{}", std::process::id()));
            let scratch = ScratchWorktree {
                workspace: workspace.to_path_buf(),
                path,
            };
            scratch.discard();
            let added = Command::new("git")
                .arg("-C")
                .arg(workspace)
                .args(["worktree", "add", "--detach"])
                .arg(&scratch.path)
                .arg("HEAD")
                .status()
                .expect("git runs");
            assert!(added.success(), "could not add the scratch worktree");
            scratch
        }

        /// A directory left by an interrupted run is not a worktree git
        /// knows, and `worktree add` refuses an existing directory: remove
        /// both ways.
        fn discard(&self) {
            let _ = Command::new("git")
                .arg("-C")
                .arg(&self.workspace)
                .args(["worktree", "remove", "--force"])
                .arg(&self.path)
                .status();
            let _ = std::fs::remove_dir_all(&self.path);
            let _ = Command::new("git")
                .arg("-C")
                .arg(&self.workspace)
                .args(["worktree", "prune"])
                .status();
        }

        fn git(&self, args: &[&str]) -> String {
            let output = Command::new("git")
                .arg("-C")
                .arg(&self.path)
                .args(args)
                .output()
                .expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }

        /// Apply `edits` to `rel`, each `from` required to be present once.
        fn inject(&self, rel: &str, edits: &[(&str, &str)]) {
            let path = self.path.join(rel);
            let mut text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{rel}: {e}"));
            for (from, to) in edits {
                assert!(
                    text.contains(from),
                    "the injection site `{from}` moved in {rel}"
                );
                text = text.replacen(from, to, 1);
            }
            std::fs::write(&path, text).expect("inject");
        }

        /// Move the baseline file to `to`, a full hash. A real move: since
        /// R11 fix round 2 an edit that keeps the hash (the comment this
        /// helper used to append) is refused as declaring nothing.
        fn move_baseline(&self, to: &str) {
            let path = self.path.join(SEMVER_BASELINE_FILE);
            std::fs::write(&path, format!("{to}\n")).expect("move the baseline");
        }

        fn api(&self) -> (Result<String, String>, String) {
            api_step_over_detailed(&self.path, &cargo_bin(), step("api").args, &["rdex"])
        }
    }

    impl Drop for ScratchWorktree {
        fn drop(&mut self) {
            self.discard();
        }
    }

    /// The step reds on real breaking changes, watched rather than
    /// reasoned, through the same path the gate runs: a scratch worktree of
    /// `HEAD` with three injections into `rdex` — `#[non_exhaustive]`
    /// **added** to `PeExportTarget` (exhaustive in the baseline, matched
    /// exhaustively by any consumer), `read_pe_exports_with_notes` made
    /// private (and dropped from the crate-root re-export), and a parameter
    /// added to `read_pe_load_config` (its two internal callers updated) —
    /// every one an item the **baseline** has, which is what makes it a
    /// break: the first draft injected into `rdex::demangle`, a module the
    /// baseline does not have, and the tool rightly saw nothing missing.
    /// Checked against the checked-in baseline by [`api_step_over`], which
    /// must red naming the file and the rule while the tool names all three
    /// lints. Then, in the same scratch, every branch of the rule in turn:
    ///
    /// 1. the break with an undeclared committed move → red naming the commit;
    /// 2. the same commit amended with a `breaking:` line → green, declared;
    /// 3. (R1) a compatible commit after the declared move → green against
    ///    the move;
    /// 4. (R1) a second, undeclared break after the declared move → red,
    ///    "second break after a declared one";
    /// 5. (R1) that break declared by a second move → green, declared by
    ///    **one** mover: the move names `first_move`, so the range since the
    ///    baseline holds only the declaring commit (a real move since R11
    ///    fix round 2; several movers in one range are covered by the unit
    ///    tests of `api_reference` and `baseline_moved`);
    /// 6. (M1) a rev the tool cannot check out → "nothing was measured".
    ///
    /// The direction of the first injection matters and was measured the
    /// wrong way first: the plan's rule-3 line said "remove
    /// `#[non_exhaustive]` from an enum", and a scratch copy with it removed
    /// from `DebugPayload` **passed** (`196 checks: 196 pass`) — correctly,
    /// because removing the attribute only widens what a consumer may
    /// write. Adding it is the break.
    ///
    /// Not `#[ignore]`d: six tool runs in the scratch's own `target/` (about
    /// two and a half minutes on the reference host, measured), which is
    /// what it costs for the one test that proves the api step can go red
    /// to run every time the gate does. A test nobody runs is a discipline,
    /// not a ratchet.
    #[test]
    fn the_api_step_reds_on_breaking_changes_in_a_scratch_copy() {
        let scratch = ScratchWorktree::of_head(&workspace_root());
        scratch.git(&["config", "user.email", "t@t"]);
        scratch.git(&["config", "user.name", "t"]);
        scratch.git(&["config", "commit.gpgsign", "false"]);

        scratch.inject(
            "rdex/src/pe_exports.rs",
            &[
                (
                    "\npub enum PeExportTarget {",
                    "\n#[non_exhaustive]\npub enum PeExportTarget {",
                ),
                (
                    "pub fn read_pe_exports_with_notes(",
                    "fn read_pe_exports_with_notes(",
                ),
            ],
        );
        scratch.inject(
            "rdex/src/lib.rs",
            // The re-export wherever rustfmt put it on its line: the site
            // is the name and its comma, not a line of its own (wave 6 task
            // 1 fix round 1 — the line reflowed when the `_typed` doors
            // joined it, and this test went red at the next HEAD).
            &[("read_pe_exports_with_notes,", "")],
        );
        scratch.inject(
            "rdex/src/pe_load_config.rs",
            &[
                (
                    "pub fn read_pe_load_config(image: &PeImage)",
                    "pub fn read_pe_load_config(image: &PeImage, _lenient: bool)",
                ),
                (
                    "read_pe_load_config(&image)",
                    "read_pe_load_config(&image, false)",
                ),
            ],
        );
        scratch.inject(
            "rdex/src/pe_process.rs",
            &[(
                "read_pe_load_config(image)",
                "read_pe_load_config(image, false)",
            )],
        );

        // Through the gate's own path, the tool's output captured so the
        // lints can be quoted.
        let (verdict, printed) = scratch.api();
        let red = verdict.expect_err("the api step must red a tree with three breaking changes");
        for lint in [
            "enum_marked_non_exhaustive",
            "function_missing",
            "function_parameter_count_changed",
        ] {
            assert!(
                printed.contains(lint),
                "the tool must name `{lint}`:\n{printed}"
            );
        }
        assert!(printed.contains("PeExportTarget"), "{printed}");
        // Which undeclared red depends on the HEAD the scratch is taken of
        // (wave 6 task 11): nothing moved since the baseline, or HEAD
        // declares a break itself ("did not move for this one"), or HEAD
        // is later than a declared move ("a second break after a declared
        // one"). Each names the baseline file; none is a green.
        assert!(
            red.contains(SEMVER_BASELINE_FILE)
                && (red.contains("did not move")
                    || red.contains("second break after a declared one")),
            "{red}"
        );
        eprintln!("api step red, as expected: {red}");

        // 1. The same break with an undeclared committed move.
        // To the parent of the commit that carries the break, as §5 says:
        // the scratch's HEAD, since the injections are not committed yet.
        let parent = scratch.git(&["rev-parse", "HEAD"]);
        scratch.move_baseline(&parent);
        scratch.git(&[
            "commit",
            "-q",
            "-am",
            "inject: move the baseline without the line",
        ]);
        let undeclared = scratch
            .api()
            .0
            .expect_err("a break with an undeclared move is red");
        assert!(undeclared.contains("no `breaking:` line"), "{undeclared}");
        eprintln!("undeclared move, as expected: {undeclared}");

        // 2. Amended with the line: declared.
        scratch.git(&[
            "commit",
            "-q",
            "--amend",
            "-m",
            "inject: move the baseline\n\nbreaking: PeExportTarget non-exhaustive, read_pe_exports_with_notes private, read_pe_load_config re-typed — an injection, VectRE uses none of it",
        ]);
        let declared = scratch
            .api()
            .0
            .expect("a break every mover declares is green");
        assert!(
            declared.contains("declared") && declared.contains("HEAD is the last"),
            "{declared}"
        );
        eprintln!("declared move, as expected: {declared}");
        let first_move = scratch.git(&["rev-parse", "HEAD"]);

        // 3. R1: a compatible commit after the declared move is green,
        //    checked against the move rather than the file.
        scratch.inject(
            "rdex/src/lib.rs",
            &[(
                "//! `deny` rather than `forbid`",
                "//! (an injected doc line)\n//! `deny` rather than `forbid`",
            )],
        );
        scratch.git(&["commit", "-q", "-am", "inject: a doc line, compatible"]);
        let compatible = scratch
            .api()
            .0
            .expect("a compatible change after a declared move is green");
        assert!(
            compatible.contains("the last declared baseline move")
                && compatible.contains(&first_move[..12]),
            "{compatible}"
        );
        eprintln!("compatible change after the declared move, as expected: {compatible}");

        // 4. R1: a second break after the declared move, undeclared: red.
        scratch.inject(
            "rdex/src/pe_imports.rs",
            &[(
                "\npub enum ThunkWidth {",
                "\n#[non_exhaustive]\npub enum ThunkWidth {",
            )],
        );
        scratch.git(&["commit", "-q", "-am", "inject: a second break, undeclared"]);
        let (second, printed) = scratch.api();
        let second = second.expect_err("a second break after a declared move must be red");
        assert!(printed.contains("ThunkWidth"), "{printed}");
        assert!(
            second.contains("second break after a declared one")
                && second.contains(&first_move[..12]),
            "{second}"
        );
        eprintln!("undeclared second break, as expected: {second}");

        // 5. R1: the second break declared by a second move: green, one mover
        //    (the range starts at the hash the file now names).
        // To the first move, which predates the second break: a hash the
        // file has not named before, so a real move.
        scratch.move_baseline(&first_move);
        scratch.git(&[
            "commit",
            "-q",
            "-am",
            "inject: declare the second break\n\nbreaking: ThunkWidth non-exhaustive — an injection",
        ]);
        let twice = scratch
            .api()
            .0
            .expect("a second break declared by a second move is green");
        let second_move = scratch.git(&["rev-parse", "HEAD"]);
        assert!(
            twice.contains(&format!(
                "breaks against {}, declared: every commit that moved {SEMVER_BASELINE_FILE} since ({})",
                &first_move[..12],
                &second_move[..12]
            )),
            "checked against the first move, declared by the one commit since it: {twice}"
        );
        eprintln!("second declared move, as expected: {twice}");

        // 6. M1: a rev the tool cannot check out is a crash, not a verdict.
        let crash = semver_check(
            &scratch.path,
            &cargo_bin(),
            step("api").args,
            "rdex",
            "deadbeefdead",
        )
        .expect_err("a bad --baseline-rev must not produce a verdict");
        assert!(crash.contains("nothing was measured"), "{crash}");
        eprintln!("bad baseline rev, as expected: {crash}");
    }

    /// Wave 6 task 11: at a HEAD that is itself the last declared move, a
    /// clean tree is judged against the baseline (HEAD's declaration covers
    /// it), and a tree that differs from HEAD is judged against HEAD — an
    /// uncommitted break is declared by nobody.
    #[test]
    fn an_uncommitted_change_on_a_declared_head_is_checked_against_head() {
        let head = "6fa3f78aed2b0000000000000000000000000000";
        let declared = ApiReference::Baseline {
            rev: "ce453bcdfd58".to_string(),
            movers: vec!["6fa3f78aed2b".to_string()],
        };
        assert_eq!(
            api_reference_for_tree(declared.clone(), head, false),
            declared,
            "a clean tree at the declaring HEAD is judged against the baseline"
        );
        let dirty = api_reference_for_tree(declared, head, true);
        assert_eq!(
            dirty,
            ApiReference::UncommittedOnDeclared {
                rev: "6fa3f78aed2b".to_string()
            }
        );
        let red = api_verdict("rdex", SemverOutcome::Breaking, &dirty).unwrap_err();
        assert!(
            red.contains("did not move") && red.contains(SEMVER_BASELINE_FILE),
            "{red}"
        );
        assert!(api_verdict("rdex", SemverOutcome::Compatible, &dirty).is_ok());
        // Nothing moved, or HEAD after the last move: the tree state does
        // not change the reference.
        for reference in [
            ApiReference::Baseline {
                rev: "ce453bcdfd58".to_string(),
                movers: Vec::new(),
            },
            ApiReference::LastMove {
                rev: "6fa3f78aed2b".to_string(),
            },
        ] {
            assert_eq!(
                api_reference_for_tree(reference.clone(), head, true),
                reference
            );
        }
    }

    /// Look a step up by name rather than by index.
    ///
    /// Written after inserting `clippy-no-pdb` broke three tests that said
    /// `GATE[2]`: an index is a claim about the *shape* of the list that every
    /// insertion invalidates, while the step's identity is what those tests are
    /// actually about. `the_gate_runs_the_documented_steps_in_order` above is
    /// the one place the order is pinned, deliberately.
    fn step(name: &str) -> &'static Step {
        GATE.iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("the gate has no step named {name}"))
    }

    /// A gate that reformats the tree during a push would turn a failure into a
    /// silent mutation of what is about to be pushed.
    #[test]
    fn fmt_checks_rather_than_rewrites() {
        let fmt = step("fmt");
        assert!(fmt.args.contains(&"--check"), "{:?}", fmt.args);
        assert!(fmt.args.contains(&"--all"), "{:?}", fmt.args);
    }

    #[test]
    fn clippy_is_a_hard_error_across_every_target() {
        let clippy = step("clippy");
        assert!(clippy.args.contains(&"--all-targets"), "{:?}", clippy.args);
        assert!(clippy.args.contains(&"--workspace"), "{:?}", clippy.args);
        let line = describe(clippy);
        assert!(line.ends_with("-- -D warnings"), "{line}");
    }

    /// Requirement: a skipped oracle must fail the gate. This is the flag that
    /// makes the skip loud, and it belongs to the test step specifically.
    #[test]
    fn the_test_step_forbids_a_silent_oracle_skip() {
        let test = step("test");
        // The name-by-name enumeration lives in one place —
        // `the_mutant_test_command_carries_every_oracle_strict_mode_variable`,
        // which derives it from what the test trees actually reference —
        // rather than restated here too, where it would drift the same way
        // the list this replaced did.
        assert_eq!(test.env, ORACLE_STRICT_ENV);
        assert!(test.args.contains(&"--workspace"), "{:?}", test.args);
    }

    #[test]
    fn describe_renders_a_pasteable_command_line() {
        let expected_env: String = ORACLE_STRICT_ENV
            .iter()
            .map(|(k, v)| format!("{k}={v} "))
            .collect();
        assert_eq!(
            describe(step("test")),
            format!("{expected_env}cargo test --workspace --no-fail-fast")
        );
        assert_eq!(describe(step("fmt")), "cargo fmt --all --check");
    }

    /// A red gate has to name everything that is red, not the first thing.
    ///
    /// Without `--no-fail-fast` cargo stops at the first failing target and the
    /// ones behind it never run at all, so a failure in `rdex` can hide
    /// whatever the differential oracle would have said. The step's own
    /// `proves` line claims every oracle ran; a run that stopped early cannot
    /// support that claim, so the flag is part of what the step means rather
    /// than a convenience.
    #[test]
    fn the_suite_runs_every_target_even_after_one_fails() {
        assert!(
            step("test").args.contains(&"--no-fail-fast"),
            "the gate's test step must not stop at the first failing target: {:?}",
            step("test").args
        );
    }

    /// A failing gate has to say which tree it was about.
    ///
    /// The pass line has carried a digest for a while; the failure paths
    /// returned before computing one, so the runs people actually argue about
    /// named no tree. Asserted against the source rather than by running a
    /// failing gate, because the alternative is a test that has to break the
    /// build to observe the message.
    #[test]
    fn every_step_failure_names_the_tree_it_was_about() {
        let source = include_str!("main.rs");
        let body = source
            .split_once("for (index, step) in GATE.iter().enumerate()")
            .expect("run_gate loops over GATE")
            .1;
        let loop_body = body
            .split_once(
                "
    let elapsed = started.elapsed()",
            )
            .expect("the loop ends before the pass line")
            .0;
        let returns = loop_body.matches("return fail(").count();
        let attributed = loop_body
            .matches("tree_attribution(&workspace, before)")
            .count();
        assert!(
            returns >= 2,
            "expected the gate loop to have failure paths to check, found {returns}"
        );
        assert_eq!(
            returns - 1,
            attributed,
            "every step failure inside the gate loop must carry tree_attribution, except the one that could not launch cargo at all: {returns} `return fail(` sites, {attributed} attributed"
        );
    }

    /// `coverage` is a launcher, and what it launches is the requirement.
    #[test]
    fn coverage_runs_the_measurement_crate_in_release() {
        let args = coverage_args(&[]);
        assert_eq!(
            args,
            vec!["run", "--release", "-p", "remu64-coverage", "--"],
            "the coverage task must run the measurement crate, optimised"
        );
    }

    /// With no arguments the measurement crate runs the checked-in sample, so
    /// `cargo xtask coverage` must forward *nothing* rather than inventing a
    /// default path here — two places deciding what the default sample is would
    /// be two places to change it.
    #[test]
    fn coverage_with_no_arguments_forwards_no_arguments() {
        assert_eq!(coverage_args(&[]).len(), COVERAGE.len());
    }

    #[test]
    fn coverage_forwards_its_arguments_after_the_separator_in_order() {
        let forwarded = vec!["@a.list".to_string(), "C:/b.dll".to_string()];
        let args = coverage_args(&forwarded);
        let separator = args.iter().position(|a| a == "--").expect("`--` is needed");
        assert_eq!(&args[separator + 1..], &["@a.list", "C:/b.dll"]);
    }

    /// The measurement reads ~100 files from outside the repository, which
    /// exist only on a Windows host with those exact system binaries installed.
    /// A gate step that fails on a colleague's machine for a reason that has
    /// nothing to do with their change is the fastest way to get the hook turned
    /// off, which costs the gate everything and buys nothing.
    #[test]
    fn coverage_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "coverage"),
            "coverage must stay a command someone runs, not a step every push pays for"
        );
    }

    // -----------------------------------------------------------------
    // `funcpeval` (wave 6 task T11c)
    // -----------------------------------------------------------------

    #[test]
    fn funcpeval_forwards_its_arguments_after_the_separator_in_order() {
        let forwarded = vec![
            "--corpus".to_string(),
            "D:/funcpeval".to_string(),
            "--only".to_string(),
            "x86-64".to_string(),
        ];
        let args = funcpeval_args(&forwarded);
        let separator = args.iter().position(|a| a == "--").expect("`--` is needed");
        assert_eq!(
            &args[separator + 1..],
            &["--corpus", "D:/funcpeval", "--only", "x86-64"]
        );
    }

    /// With nothing to forward the command must still name no corpus of its
    /// own: a default path would make "it measured something" depend on what
    /// happens to be on the host, which is the failure mode the example's own
    /// "no sample found" exit is written against.
    #[test]
    fn funcpeval_invents_no_corpus_of_its_own() {
        assert_eq!(funcpeval_args(&[]), FUNCPEVAL);
        assert!(
            !FUNCPEVAL.iter().any(|a| a.contains("corpus")),
            "the corpus is the caller's to name: {FUNCPEVAL:?}"
        );
    }

    // -----------------------------------------------------------------
    // `fuzz` (task FUZZ)
    // -----------------------------------------------------------------

    /// The targets come from `rdex/fuzz/Cargo.toml`, and each has its
    /// committed seeds: a target added without seeds, or a manifest the
    /// parser misreads, is named here rather than at the first run.
    #[test]
    fn every_fuzz_target_the_manifest_declares_has_committed_seeds() {
        let root = workspace_root();
        let targets = fuzz_targets(&root).expect("rdex/fuzz/Cargo.toml's targets");
        assert_eq!(
            targets,
            [
                "clr_metadata",
                "pointer_tables",
                "pe_relocations",
                "minidump_streams",
                "demangle"
            ]
        );
        for target in &targets {
            let seeds = root.join(FUZZ_SEEDS).join(target);
            let count = std::fs::read_dir(&seeds)
                .unwrap_or_else(|error| panic!("reading {}: {error}", seeds.display()))
                .count();
            assert!(
                count > 0,
                "{target} has no committed seed in {}",
                seeds.display()
            );
        }
    }

    #[test]
    fn fuzz_runs_the_named_target_for_the_time_given_on_four_workers() {
        let root = PathBuf::from("W");
        let targets = vec!["clr_metadata".to_string(), "pointer_tables".to_string()];
        let args: Vec<String> = ["pointer_tables", "--time", "3600"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let run = parse_fuzz_args(&args, &root, &targets).expect("parses");
        assert_eq!(run.jobs, FUZZ_DEFAULT_JOBS);
        assert_eq!(run.jobs, 4);
        assert_eq!(
            run.corpus,
            root.join("target")
                .join("fuzz")
                .join("pointer_tables")
                .join("corpus")
        );
        let argv = fuzz_args(&run, &root);
        let at = |flag: &str| argv.iter().position(|a| a == flag);
        assert_eq!(&argv[..5], ["run", "nightly", "cargo", "fuzz", "run"]);
        assert!(at("--fuzz-dir").is_some_and(|i| argv[i + 1] == FUZZ_DIR));
        assert!(at("-a").is_some() && at("-s").is_some_and(|i| argv[i + 1] == "none"));
        for flag in [
            "-fork=4",
            "-max_total_time=3600",
            "-ignore_crashes=1",
            "-ignore_timeouts=1",
            "-ignore_ooms=1",
        ] {
            assert!(at(flag).is_some(), "{flag} in {argv:?}");
        }
        // The seeds are a corpus directory after the growing one, read only.
        let target = at("pointer_tables").expect("the target");
        assert_eq!(argv[target + 1], run.corpus.display().to_string());
        assert!(argv[target + 2].ends_with("pointer_tables"));
        let with_jobs: Vec<String> = ["clr_metadata", "--time", "60", "--jobs", "2"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let run = parse_fuzz_args(&with_jobs, &root, &targets).expect("parses");
        assert!(fuzz_args(&run, &root).contains(&"-fork=2".to_string()));
        // Per-target limits (fix round 1, M5): 10 s for pointer_tables, 2 s
        // for the fast readers, a slow unit at a quarter of each.
        assert!(argv.contains(&"-timeout=10".to_string()), "{argv:?}");
        assert!(
            argv.contains(&"-report_slow_units=2".to_string()),
            "{argv:?}"
        );
        let clr = fuzz_args(&run, &root);
        assert!(clr.contains(&"-timeout=2".to_string()), "{clr:?}");
        assert!(clr.contains(&"-report_slow_units=1".to_string()), "{clr:?}");
    }

    #[test]
    fn fuzz_refuses_an_unknown_target_and_a_run_without_a_time() {
        let root = PathBuf::from("W");
        let targets = vec!["clr_metadata".to_string()];
        let parse = |words: &[&str]| {
            let args: Vec<String> = words.iter().map(|s| s.to_string()).collect();
            parse_fuzz_args(&args, &root, &targets)
        };
        assert!(parse(&["clr_metadata"]).unwrap_err().contains("--time"));
        assert!(
            parse(&["nope", "--time", "5"])
                .unwrap_err()
                .contains("not a fuzz target")
        );
        assert!(
            parse(&["--time", "5"])
                .unwrap_err()
                .contains("name a target")
        );
        assert!(parse(&["clr_metadata", "--time", "0"]).is_err());
        assert!(parse(&["clr_metadata", "--time", "5", "--jobs", "0"]).is_err());
        assert!(parse(&["clr_metadata", "--time", "5", "--bogus"]).is_err());
    }

    /// Fuzzing is open-ended: the gate replays the committed findings
    /// (`rdex/tests/fuzz_regressions.rs`, part of the suite) and never runs
    /// the fuzzer.
    #[test]
    fn fuzz_is_not_a_gate_step() {
        assert!(!GATE.iter().any(|step| step.name == "fuzz"));
        assert!(
            !GATE.iter().any(|step| step.args.contains(&"fuzz")),
            "no gate step may run cargo-fuzz"
        );
    }

    /// The corpus is gigabytes of binaries this repository does not hold, half
    /// of it is malware, and the result is a dated record rather than a
    /// ratchet. Every one of those is a reason it cannot be a step every push
    /// pays for.
    #[test]
    fn funcpeval_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "funcpeval"),
            "funcpeval must stay a command someone runs, not a step every push pays for"
        );
        assert!(
            !GATE
                .iter()
                .any(|step| step.args.contains(&"funcpeval") || step.args.contains(&"--example")),
            "no gate step may run the funcpeval example"
        );
    }

    // -----------------------------------------------------------------
    // `mutants`
    // -----------------------------------------------------------------

    /// The checked-in record, as the tests see it. Read at compile time so a
    /// malformed record fails `cargo test` and not only the hour-long command.
    const RECORD: &str = include_str!("../../remu64/tests/mutants.recorded");

    fn scope(slug: &str) -> &'static MutantsTarget {
        MUTANTS_SCOPE
            .iter()
            .find(|t| t.slug == slug)
            .expect("slug must be in the scope")
    }

    /// The same reason `coverage_is_not_a_gate_step` exists, an order of
    /// magnitude more so: a full run is tens of minutes to hours. A push gate
    /// nobody can afford to wait for is a push gate that gets bypassed.
    #[test]
    fn mutants_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "mutants"),
            "mutation testing is a periodic step, not a cost every push pays for"
        );
    }

    /// The whole point of running the suite per mutant is that the suite is
    /// the thing doing the catching. If the differential oracle skips inside
    /// the mutant's test command, every mutant in the engine's arithmetic is
    /// scored for the wrong reason — and then written into a checked-in record
    /// that looks like a measurement.
    ///
    /// The expected set is not a literal list here on purpose: a list beside
    /// `ORACLE_STRICT_ENV` is exactly the trap `ORACLE_STRICT_ENV`'s own
    /// preamble warns about — a second place that has to be remembered and
    /// can drift. `find_strict_env_names` walks `remu64/tests/` and
    /// `rdex/tests/` the same way a human would `grep` before adding one, so
    /// a fifth `REMU64_REQUIRE_*`/`RDEX_REQUIRE_*` variable that lands in test
    /// code without being carried here fails this test by construction,
    /// rather than by someone remembering to update this test to match it.
    #[test]
    fn the_mutant_test_command_carries_every_oracle_strict_mode_variable() {
        let test = GATE
            .iter()
            .find(|step| step.name == "test")
            .expect("GATE has a `test` step");
        assert_eq!(test.env, ORACLE_STRICT_ENV);
        assert!(ORACLE_STRICT_ENV.iter().all(|(_, v)| *v == "1"));

        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask is a workspace member, one directory below the root");
        let mut referenced = BTreeSet::new();
        for tree in ["remu64/tests", "rdex/tests"] {
            find_strict_env_names(&workspace_root.join(tree), &mut referenced);
        }
        let carried: BTreeSet<&str> = ORACLE_STRICT_ENV.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            referenced,
            carried.into_iter().map(String::from).collect(),
            "every REMU64_REQUIRE_*/RDEX_REQUIRE_* variable referenced under \
             remu64/tests/ or rdex/tests/ must be carried in ORACLE_STRICT_ENV \
             (found vs. carried differ above) — see the doc comment on \
             ORACLE_STRICT_ENV for why an unset variable is a silent skip, not \
             a loud one"
        );
    }

    /// Walk `dir` recursively and collect every `REMU64_REQUIRE_*` /
    /// `RDEX_REQUIRE_*` identifier appearing anywhere in a `.rs` file under
    /// it — in a `std::env::var("...")` call, a doc comment, an assertion
    /// message, wherever. Over-collecting a name mentioned only in prose is
    /// harmless; the test above compares sets and either variable class not
    /// being *executed* here defeats its own point.
    fn find_strict_env_names(dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                find_strict_env_names(&path, out);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            strict_env_names_in(&text, out);
        }
    }

    /// The name-finding half of [`find_strict_env_names`], split out so the one
    /// rule it has can be checked against text instead of against a directory.
    fn strict_env_names_in(text: &str, out: &mut BTreeSet<String>) {
        for prefix in ["REMU64_REQUIRE_", "RDEX_REQUIRE_"] {
            let mut rest = text;
            while let Some(start) = rest.find(prefix) {
                let candidate = &rest[start..];
                let end = candidate
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(candidate.len());
                // The bare prefix is the *family*, not a member of it:
                // `REMU64_REQUIRE_*` in a doc comment, and the literal that a
                // scanner like this one has to hold in order to find the family
                // at all — `remu64/tests/differential/census.rs` contains both,
                // because it scans the same way for the same reason. Neither is
                // a variable anything reads, and collecting one makes this test
                // demand that `ORACLE_STRICT_ENV` carry a name that cannot be
                // set.
                if end > prefix.len() {
                    out.insert(candidate[..end].to_string());
                }
                rest = &candidate[end.max(1)..];
            }
        }
    }

    /// A real name is found; the bare prefix is not a name.
    #[test]
    fn the_family_prefix_is_not_a_variable() {
        let mut found = BTreeSet::new();
        strict_env_names_in(
            "/// Every `REMU64_REQUIRE_*` variable, and the literal \
             \"REMU64_REQUIRE_\" a scanner holds.\n\
             std::env::var(\"REMU64_REQUIRE_AVX\");\n\
             std::env::var(\"RDEX_REQUIRE_WIN64_ORACLE\");\n",
            &mut found,
        );
        assert_eq!(
            found,
            ["RDEX_REQUIRE_WIN64_ORACLE", "REMU64_REQUIRE_AVX"]
                .into_iter()
                .map(String::from)
                .collect::<BTreeSet<String>>()
        );
    }

    // -----------------------------------------------------------------
    // "Did this run actually happen?"
    //
    // The regression these pin is a real void run: the host's system drive
    // filled, Windows stopped being able to start a process, and 192 mutants
    // were scored `unviable` having never reached `rustc`. The counts added
    // up and no survivor appeared, so the command said `ok`.
    // -----------------------------------------------------------------

    /// The exact status the void run wrote 192 times, and the ones that must
    /// keep passing beside it.
    #[test]
    fn a_phase_that_could_not_start_is_not_a_measurement() {
        // STATUS_DLL_INIT_FAILED: the process could not be created at all.
        assert!(phase_never_ran("Failure(-1073741502)"));
        // cargo ran and judged: a compile error, or a failing test.
        assert!(!phase_never_ran("Failure(101)"));
        assert!(!phase_never_ran("Success"));
        // A mutant that built and then hung is a real outcome with its own
        // column, not a run that never happened.
        assert!(!phase_never_ran("Timeout"));
        // Anything else, including whatever a future cargo-mutants adds:
        // refuse and be told, rather than pass.
        assert!(phase_never_ran("Failure(1)"));
        assert!(phase_never_ran("Signalled(9)"));
        assert!(phase_never_ran("Other"));
        assert!(phase_never_ran("SomethingNew(3)"));
    }

    /// A log carries one `*** result:` per phase, so the check has to look at
    /// all of them: a build that never started is followed by no test at all.
    #[test]
    fn a_log_is_read_phase_by_phase() {
        let healthy = "*** cargo test --no-run\n*** result: Success\n\
                       *** cargo test\n*** result: Failure(101)\n";
        assert_eq!(log_never_ran(healthy), None);

        let void = "*** remu64/src/x.rs:1:1: replace foo with 0\n\
                    *** cargo test --no-run\n*** result: Failure(-1073741502)\n";
        assert_eq!(log_never_ran(void), Some("Failure(-1073741502)"));

        // Nothing to say about a log with no result line yet — the run is
        // still going, and `read_counts` is what reports an unfinished run.
        assert_eq!(log_never_ran("*** cargo test --no-run\n"), None);
    }

    /// The message has to say the run is void and must not be recorded,
    /// because the failure mode is that somebody records it.
    #[test]
    fn the_never_ran_message_refuses_the_run_rather_than_reporting_a_count() {
        let never = vec![(
            "data_transfer.rs_line_996_col_17.log".to_string(),
            "Failure(-1073741502)".to_string(),
        )];
        let message = never_ran_failure("remu64/src/engine/instructions/data_transfer.rs", &never);
        assert!(message.contains("never ran"), "{message}");
        assert!(message.contains("not `unviable`"), "{message}");
        assert!(message.contains("Do not record it"), "{message}");
        assert!(
            message.contains("data_transfer.rs_line_996_col_17.log"),
            "{message}"
        );
    }

    /// A run that generated nothing is the one void shape `runs_that_never_
    /// happened` is blind to, because it looks for logs and there are none.
    #[test]
    fn a_run_that_generated_no_mutants_is_refused_rather_than_reported() {
        let dir = Path::new("target/mutants/memory");
        let refused = a_run_that_generated_nothing("remu64/src/memory.rs", 0, dir)
            .expect("a run that generated nothing must be refused");
        assert!(refused.contains("measured NOTHING"), "{refused}");
        assert!(
            refused.contains("no block to paste"),
            "the message must refuse the paste, because pasting it is the failure: {refused}"
        );
        // And a real run must pass straight through, or every sweep is refused.
        assert_eq!(
            a_run_that_generated_nothing("remu64/src/memory.rs", 390, dir),
            None
        );
        assert_eq!(a_run_that_generated_nothing("x", 1, dir), None);
    }

    #[test]
    fn mutants_args_name_the_file_and_the_output_and_nothing_else_moves() {
        let args = mutants_args(scope("evex").path, Path::new("target/mutants/evex"));
        assert_eq!(args[0], "mutants");
        // Measured 2026-09-07: without this, a sweep spent 380 s copying the
        // `target/` directories of agent worktrees under `.claude/` — which
        // `--copy-target=false` does not reach, because they are not the
        // workspace's own — and then died on a file that moved under it.
        assert!(
            args.iter().any(|a| a == "--gitignore=true"),
            "the copy must honour .gitignore, or it copies whatever the \
             repository declines to track: {args:?}"
        );
        // The two flags the record's meaning depends on.
        assert!(
            args.iter().any(|a| a == "--test-workspace=false"),
            "{args:?}"
        );
        // `--copy-target` and `--gitignore` are mutually exclusive in
        // cargo-mutants, because the second subsumes the first: `/target` is
        // the first line of this repository's `.gitignore`. Passing both is a
        // hard error from the tool, so the old flag must stay gone.
        assert!(
            !args.iter().any(|a| a.starts_with("--copy-target")),
            "--copy-target cannot be combined with --gitignore: {args:?}"
        );
        // A timeout must be present: an infinite loop is a mutation outcome,
        // not a reason for the sweep to hang.
        let timeout = args
            .iter()
            .position(|a| a == "--timeout")
            .expect("--timeout");
        assert!(args[timeout + 1].parse::<u32>().expect("seconds") >= 600);
        // The profile is part of what the record records: a mutant scored under
        // `dev` was scored against a differently-built suite than one scored
        // under `mutants`, and the workspace `Cargo.toml` documents the
        // measured difference. Losing this flag would not fail anything at
        // runtime — it would silently make the sweep four hours longer per file
        // and quietly change the thing being measured.
        let profile = args
            .iter()
            .position(|a| a == "--profile")
            .expect("--profile");
        assert_eq!(args[profile + 1], "sweep");
        let file = args.iter().position(|a| a == "--file").expect("--file");
        assert_eq!(args[file + 1], "remu64/src/engine/evex.rs");
        let output = args.iter().position(|a| a == "--output").expect("--output");
        assert_eq!(args[output + 1], "target/mutants/evex");
    }

    /// A scope is a decision, and a decision has a reason and no duplicates.
    #[test]
    fn every_scope_entry_is_a_real_file_with_a_reason_and_a_unique_slug() {
        let mut slugs = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for target in MUTANTS_SCOPE {
            assert!(slugs.insert(target.slug), "duplicate slug {}", target.slug);
            assert!(paths.insert(target.path), "duplicate path {}", target.path);
            assert!(
                !target.path.contains('\\'),
                "scope paths are spelled with forward slashes: {}",
                target.path
            );
            assert!(
                target.because.len() > 40,
                "{} is in the scope without saying why",
                target.path
            );
            assert!(
                workspace_root().join(target.path).is_file(),
                "{} is in the scope but is not a file",
                target.path
            );
        }
    }

    #[test]
    fn the_checked_in_record_parses() {
        parse_record(RECORD).expect("remu64/tests/mutants.recorded must parse");
    }

    /// The honesty property. Every file in the scope is either measured or
    /// explicitly recorded as *not* measured with a reason. A record that
    /// silently omits a file it never ran is the failure this task exists to
    /// prevent, one level up from the survivors themselves.
    #[test]
    fn every_scope_file_is_either_measured_or_recorded_as_not_measured() {
        let record = parse_record(RECORD).expect("record parses");
        for target in MUTANTS_SCOPE {
            let measured = record.file(target.path).is_some();
            let excused = record.is_not_measured(target.path);
            assert!(
                measured ^ excused,
                "{} must appear in the record exactly once, as a `file:` block or as a \
                 `not-measured:` line (measured={measured}, not-measured={excused})",
                target.path
            );
        }
    }

    /// The tree the record accounts for, and where that boundary comes from.
    ///
    /// `remu64/src` — the engine — and deliberately not the whole workspace.
    /// The boundary is not wherever a glob happened to land; it is where the
    /// *measurement* stops. [`MUTANTS`] passes `--test-workspace=false`, so a
    /// sweep scores every mutant with `remu64`'s own suite and nothing else. A
    /// mutant in `rdex`, `remu64-tui`, `remu64-protocol`, `remu64-coverage` or
    /// `xtask` would be run against a suite that never loads the mutated crate,
    /// so it would survive by construction: the record would fill with
    /// survivors that say nothing about any test, which is the opposite of what
    /// it is for. `cargo mutants --list` counts 4,505 of them against
    /// `remu64/src`'s 11,280 (measured 2026-09-13), so this is a real omission
    /// and not a rounding error — it is a *different command*, not a wider glob
    /// of this one, and `a_crate_added_to_the_workspace_has_to_revisit_the_
    /// records_boundary` below is what stops that argument from going stale in
    /// silence.
    const ACCOUNTED_TREE: &str = "remu64/src";

    /// Every `.rs` file under [`ACCOUNTED_TREE`], workspace-relative and spelled
    /// with forward slashes — the way the record and `cargo mutants --file`
    /// both spell them.
    fn engine_source_files() -> Vec<String> {
        let root = workspace_root();
        let mut paths = Vec::new();
        collect_engine_sources(&root.join(ACCOUNTED_TREE), &root, &mut paths);
        // A walk that finds nothing makes every check built on it pass
        // vacuously, which is this project's fourth rule exactly: the dangerous
        // defect is the check that cannot fail. The engine has had more than
        // thirty source files since Stage 2 and is not going to shrink past it.
        assert!(
            paths.len() > 30,
            "found only {} source files under {ACCOUNTED_TREE}; the walk is broken, and \
             every check built on it would pass by finding nothing to check",
            paths.len()
        );
        paths.sort();
        paths
    }

    fn collect_engine_sources(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_engine_sources(&path, root, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(workspace_relative(root, &path));
            }
        }
    }

    /// The honesty property, one level up from the scope — and the one that was
    /// missing.
    ///
    /// Every other check here is **scope-relative**:
    /// `every_file_in_the_scope_is_actually_measured`,
    /// `every_scope_file_is_either_measured_or_recorded_as_not_measured` and the
    /// test below all compare the record against [`MUTANTS_SCOPE`], and nothing
    /// compared the list against the tree. So the record could open with a
    /// header calling itself a gate, show every file in the list measured, and have no
    /// way whatever to say that the other 30,000-odd lines of the engine were
    /// never asked — `engine.rs`, the largest file in the workspace and the
    /// dispatcher every instruction goes through, appeared nowhere in it. Three
    /// checks that cannot fail for a file nobody added to the list.
    ///
    /// This one is tree-relative, so the tree is the authority and the list is
    /// an opinion about it.
    #[test]
    fn every_file_in_the_engine_tree_is_accounted_for_by_the_record() {
        let record = parse_record(RECORD).expect("record parses");
        let (mut unaccounted, mut both) = (Vec::new(), Vec::new());
        for path in engine_source_files() {
            match (record.file(&path).is_some(), record.is_not_measured(&path)) {
                (false, false) => unaccounted.push(path),
                (true, true) => both.push(path),
                _ => {}
            }
        }
        assert!(
            unaccounted.is_empty(),
            "{} file(s) under {ACCOUNTED_TREE} appear nowhere in {RECORD_PATH}. Each must \
             be either a `file:` block or a `not-measured: <path> -- <why it has not been \
             measured>` line, because a record that can only describe a curated list \
             cannot say what that list leaves out: {}",
            unaccounted.len(),
            unaccounted.join(", ")
        );
        assert!(
            both.is_empty(),
            "{} file(s) are both measured and excused in {RECORD_PATH}, which are \
             contradictory claims: {}",
            both.len(),
            both.join(", ")
        );
    }

    /// Everything the record names is a real file in the tree it accounts for.
    ///
    /// **This assertion was inverted on 2026-09-13, and the old one was wrong.**
    /// It read `MUTANTS_SCOPE.iter().any(|t| t.path == path)` — every path in
    /// the record had to be in the scope — which made the curated list the
    /// authority over the measurement, and this project's first rule is that a
    /// list is never the authority. It is also the specific thing that made the
    /// record structurally unable to admit what it had not covered: the moment
    /// somebody writes the `not-measured:` line saying `engine.rs` was never
    /// swept, the old test fails, so the only way to keep it green was to stay
    /// silent. A check whose green state requires the record to say less is
    /// worse than no check.
    ///
    /// The property actually worth having is the anti-drift one, and it
    /// survives here intact and slightly stronger: a path the record names that
    /// is not a file under [`ACCOUNTED_TREE`] is a rename, a typo or a deleted
    /// file, and still fails — now against the tree rather than against another
    /// hand-maintained list.
    #[test]
    fn the_record_describes_only_files_that_exist_in_the_engine_tree() {
        let record = parse_record(RECORD).expect("record parses");
        let tree: BTreeSet<String> = engine_source_files().into_iter().collect();
        for path in record
            .files
            .iter()
            .map(|f| f.path.as_str())
            .chain(record.not_measured.iter().map(|n| n.path.as_str()))
        {
            assert!(
                tree.contains(path),
                "{path} is named in {RECORD_PATH} but is not a file under \
                 {ACCOUNTED_TREE}; the record and the tree have drifted"
            );
        }
    }

    /// A crate added to the workspace has to revisit the record's boundary.
    ///
    /// The argument on [`ACCOUNTED_TREE`] is an argument about *this* set of
    /// crates: the record stops at the engine because a sweep runs the engine's
    /// suite and nothing else. An argument nothing checks is prose, and prose
    /// about a boundary is exactly how a boundary ends up being wherever the
    /// glob landed. A ninth member — or a rename of one of these eight — makes
    /// this fail and puts the question back in front of whoever is adding it:
    /// is the new crate covered by a sweep of `remu64`, and if not, what
    /// measures it? Cheap, and it can fail, which is the whole point.
    #[test]
    fn a_crate_added_to_the_workspace_has_to_revisit_the_records_boundary() {
        let manifest = std::fs::read_to_string(workspace_root().join("Cargo.toml"))
            .expect("the workspace Cargo.toml");
        let list = manifest
            .split_once("members")
            .and_then(|(_, rest)| rest.split_once('['))
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(list, _)| list.to_string())
            .expect("[workspace] members = [ ... ]");
        let members: BTreeSet<&str> = list
            .split(',')
            .map(|m| m.trim().trim_matches('"'))
            .filter(|m| !m.is_empty())
            .collect();
        assert_eq!(
            members,
            BTreeSet::from([
                "rdex",
                "remu64",
                "remu64-coverage",
                "remu64-protocol",
                "remu64-tui",
                "vendor/cpp_demangle",
                "vendor/msvc-demangler",
                "xtask",
            ]),
            "the workspace members changed. {RECORD_PATH} accounts for {ACCOUNTED_TREE} only, because a sweep passes --test-workspace=false and scores every mutant with remu64's suite. vendor/msvc-demangler and vendor/cpp_demangle are not in that sweep: their own tests, rdex's demangle oracle and the demangle fuzz target measure them. Decide what measures the next member before updating this list"
        );
    }

    // -----------------------------------------------------------------
    // `recheck_decision` — `--recheck` against a file the record says was
    // never measured, which must answer with the recorded reason rather than
    // with a mismatch against an outcome directory that was never populated.
    // -----------------------------------------------------------------

    /// Every `not-measured:` file in the checked-in record must be skippable
    /// by `--recheck`, and this test iterates **the record**.
    ///
    /// **It used to iterate [`MUTANTS_SCOPE`], and that is why it never ran.**
    /// Its body sat inside `if record.is_not_measured(target.path)`, while
    /// `every_file_in_the_scope_is_actually_measured` twenty lines below
    /// asserts that no scope member is *ever* recorded `not-measured:`. Two
    /// checks whose premises contradict: the second one passing is exactly what
    /// guarantees the first one's loop body is unreachable, so this test could
    /// not fail, and `recheck_decision`'s `SkipNotMeasured` arm was dead in
    /// production for the same reason — the only thing the command could
    /// address was a scope entry. That is this project's fourth rule inside its
    /// own toolchain, and it was invisible until task 110 put 32 real
    /// `not-measured:` entries in the record and the machinery still could not
    /// see one of them.
    ///
    /// The subject is now the record's own queue, which is 32 entries and not
    /// zero, and `address` is what makes each of them a thing the command can
    /// be handed. `the_not_measured_queue_is_not_empty` below pins the one
    /// property this test cannot state about itself: that it iterated
    /// something. Losing that would return it to exactly where it was.
    #[test]
    fn recheck_skips_every_not_measured_file_in_the_record_instead_of_failing() {
        let record = parse_record(RECORD).expect("record parses");
        for entry in &record.not_measured {
            assert_eq!(
                recheck_decision(&entry.path, &record, true),
                RecheckDecision::SkipNotMeasured,
                "{} is recorded not-measured, so --recheck must skip it rather than \
                 read an outcome directory it never had",
                entry.path
            );
            let addressed = address(queued_slug(&entry.path), &record)
                .unwrap_or_else(|| panic!("{} must be addressable by its slug", entry.path));
            assert_eq!(
                addressed.path(),
                entry.path,
                "a queued file's slug must address the file it is the slug of"
            );
            assert_eq!(
                recheck_decision(addressed.path(), &record, true),
                RecheckDecision::SkipNotMeasured,
                "{} must skip when reached the way the command reaches it",
                entry.path
            );
        }
    }

    /// The guard on the test above, and the reason the pair is not the same
    /// defect in a new shape: a loop over an empty collection asserts nothing,
    /// and the previous version of that test was green for precisely that
    /// reason for months.
    ///
    /// This is deliberately a statement about the record rather than about the
    /// scope. If the queue ever empties — every file in `remu64/src` measured —
    /// this fails, and that failure is the right one to get: it is the moment
    /// the test above stops having a subject, and whoever empties the queue
    /// should delete both rather than leave a check that cannot fail behind.
    #[test]
    fn the_not_measured_queue_is_not_empty() {
        let record = parse_record(RECORD).expect("record parses");
        assert!(
            record.not_measured.len() > 20,
            "the record's not-measured queue is {} entries. \
             `recheck_skips_every_not_measured_file_in_the_record_instead_of_failing` \
             iterates it, so an empty queue makes that test vacuous the way iterating \
             MUTANTS_SCOPE did",
            record.not_measured.len()
        );
    }

    /// The file this whole record exists to gate: `--recheck` against a
    /// measured file must still take the normal path, because that comparison
    /// is the entire point of `--recheck`.
    #[test]
    fn recheck_against_a_measured_file_still_proceeds() {
        let record = parse_record(RECORD).expect("record parses");
        let evex = scope("evex");
        assert!(!record.is_not_measured(evex.path));
        assert_eq!(
            recheck_decision(evex.path, &record, true),
            RecheckDecision::Proceed
        );
    }

    /// A name the command is handed resolves to the scope first and the
    /// record's queue second, by slug or by path either way.
    #[test]
    fn a_queued_file_is_addressable_by_slug_and_by_path_and_a_scope_entry_still_wins() {
        let record = parse_record(RECORD).expect("record parses");
        let queued = record
            .not_measured
            .first()
            .expect("the queue is not empty")
            .path
            .clone();
        let slug = queued_slug(&queued);
        assert_eq!(address(slug, &record).expect("by slug").path(), queued);
        assert_eq!(address(&queued, &record).expect("by path").path(), queued);
        let file_name = format!("{slug}.rs");
        assert_eq!(
            address(&file_name, &record).expect("by file name").path(),
            queued,
            "{file_name} is how the record's own prose names this file"
        );
        assert!(matches!(
            address(slug, &record).expect("by slug"),
            Addressed::Queued { .. }
        ));
        assert!(matches!(
            address("evex", &record).expect("a scope slug"),
            Addressed::InScope(_)
        ));
        assert!(
            address("no_such_file", &record).is_none(),
            "a name in neither document must be refused, not guessed at"
        );
    }

    /// Slugs are what a user types, so two files must not answer to the same
    /// one. The scope's are hand-written and the queue's are derived from the
    /// file name, so nothing stops them colliding except this.
    #[test]
    fn addressable_names_are_unambiguous() {
        let record = parse_record(RECORD).expect("record parses");
        let mut seen: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for target in MUTANTS_SCOPE {
            seen.insert(target.slug.to_string(), target.path.to_string());
        }
        for entry in &record.not_measured {
            let slug = queued_slug(&entry.path).to_string();
            if let Some(other) = seen.insert(slug.clone(), entry.path.clone()) {
                panic!(
                    "`{slug}` addresses two different files, {other} and {}. \
                     A slug is what somebody types to spend hours on one file",
                    entry.path
                );
            }
        }
    }

    /// Without `--recheck`, naming a `not-measured:` file by slug is the
    /// deliberate way to *start* measuring it — it must still launch the
    /// campaign, not silently skip.
    ///
    /// This used to read the rule off the checked-in record, which named
    /// `packed_misc.rs`. Since 2026-09-09 that file has a block of its own and
    /// the record carries **no** `not-measured:` line, so there is no longer a
    /// real subject to state the rule over. Stating it against a record built
    /// for the purpose is what keeps this a test of the *rule* — the one the
    /// sixth file added to `MUTANTS_SCOPE` will meet on its first run — rather
    /// than a test of which files happen to be measured today, which would
    /// have to be rewritten every time one of them is. The path still comes
    /// from the real scope, so a slug that stops existing still fails here.
    #[test]
    fn a_full_run_of_a_not_measured_file_still_proceeds() {
        let target = scope("packed_misc");
        let record = parse_record(&format!(
            "not-measured: {} -- the sixth file, on the day before it is run\n",
            target.path
        ))
        .expect("record parses");
        assert!(record.is_not_measured(target.path));
        assert_eq!(
            recheck_decision(target.path, &record, false),
            RecheckDecision::Proceed
        );
    }

    /// The record now measures the whole scope, and that is a claim worth
    /// pinning rather than a fact to notice: `every_scope_file_is_either_
    /// measured_or_recorded_as_not_measured` above is satisfied by an excuse
    /// as well as by a measurement, so on its own it cannot tell the two
    /// apart. This one says which of the two the tree is in today, and turns a
    /// silent regression to `not-measured:` into a failure that names it.
    #[test]
    fn every_file_in_the_scope_is_actually_measured() {
        let record = parse_record(RECORD).expect("record parses");
        let excused: Vec<&str> = MUTANTS_SCOPE
            .iter()
            .map(|t| t.path)
            .filter(|p| record.is_not_measured(p))
            .collect();
        assert!(
            excused.is_empty(),
            "the mutation scope is no longer fully measured; \
             {} file(s) fell back to `not-measured:`: {}",
            excused.len(),
            excused.join(", ")
        );
    }

    const ONE_BLOCK: &str = "\
file: remu64/src/engine/evex.rs
measured: 2026-09-03 commit deadbee
counts: generated=3 caught=2 missed=1 unviable=0 timeout=0
survivor: remu64/src/engine/evex.rs:1:1: replace a with b
reason: unobservable — b is what a already is
";

    #[test]
    fn a_well_formed_block_parses_into_its_parts() {
        let record = parse_record(ONE_BLOCK).expect("parses");
        let file = record.file("remu64/src/engine/evex.rs").expect("the block");
        assert_eq!(file.counts.generated, 3);
        assert_eq!(file.counts.caught, 2);
        assert_eq!(file.survivors.len(), 1);
        assert_eq!(
            file.survivors[0].mutant,
            "remu64/src/engine/evex.rs:1:1: replace a with b"
        );
        assert!(file.survivors[0].reason.contains("unobservable"));
    }

    /// The rule the record exists to enforce on itself.
    #[test]
    fn a_survivor_without_a_reason_is_refused() {
        let text = ONE_BLOCK.replace("reason: unobservable — b is what a already is\n", "");
        let err = parse_record(&text).expect_err("an unexplained survivor must not parse");
        assert!(err.contains("no `reason:`"), "{err}");
    }

    /// `unviable` folded into `caught` is the specific arithmetic this refuses:
    /// a mutant that did not compile had no test run against it.
    #[test]
    fn counts_that_do_not_add_up_are_refused() {
        let text = ONE_BLOCK.replace(
            "counts: generated=3 caught=2 missed=1 unviable=0 timeout=0",
            "counts: generated=3 caught=3 missed=1 unviable=0 timeout=0",
        );
        let err = parse_record(&text).expect_err("a lost category must not parse");
        assert!(err.contains("not caught"), "{err}");
    }

    #[test]
    fn a_missing_count_is_refused() {
        let text = ONE_BLOCK.replace(" unviable=0", "");
        let err = parse_record(&text).expect_err("a missing category must not parse");
        assert!(err.contains("unviable"), "{err}");
    }

    /// A block claiming survivors it does not name is a count, and a count is a
    /// diary.
    #[test]
    fn a_missed_count_without_matching_identities_is_refused() {
        let text = ONE_BLOCK
            .replace("missed=1", "missed=2")
            .replace("counts: generated=3", "counts: generated=4");
        let err = parse_record(&text).expect_err("a count without identities must not parse");
        assert!(err.contains("names 1 survivor"), "{err}");
    }

    #[test]
    fn an_unknown_key_is_refused_rather_than_ignored() {
        let text = format!("{ONE_BLOCK}surviver: typo\n");
        let err = parse_record(&text).expect_err("a typo must not be silently dropped");
        assert!(err.contains("unknown key"), "{err}");
    }

    #[test]
    fn a_not_measured_line_without_a_reason_is_refused() {
        let err = parse_record("not-measured: remu64/src/engine/evex.rs\n")
            .expect_err("a file left out silently must not parse");
        assert!(err.contains("not-measured"), "{err}");
    }

    #[test]
    fn a_file_recorded_twice_is_refused() {
        let text = format!("{ONE_BLOCK}{ONE_BLOCK}");
        let err = parse_record(&text).expect_err("two blocks for one file must not parse");
        assert!(err.contains("recorded twice"), "{err}");
    }

    /// Windows prints the mutant with backslashes; the record is checked in
    /// with forward ones. Only the path is rewritten — a backslash after the
    /// location belongs to the mutated expression.
    #[test]
    fn a_windows_spelled_mutant_matches_the_recorded_one() {
        assert_eq!(
            normalize_mutant("remu64\\src\\engine\\evex.rs:1:1: replace a with b"),
            "remu64/src/engine/evex.rs:1:1: replace a with b"
        );
        assert_eq!(
            normalize_mutant("a\\b.rs:1:1: replace x with \"c\\\\d\""),
            "a/b.rs:1:1: replace x with \"c\\\\d\""
        );
    }

    fn survivor(mutant: &str) -> RecordedSurvivor {
        RecordedSurvivor {
            mutant: mutant.to_string(),
            reason: "argued for elsewhere".to_string(),
        }
    }

    /// The gate, in the direction that matters: a survivor nobody has argued
    /// for fails the run and is named.
    #[test]
    fn a_survivor_the_record_does_not_name_fails_the_run() {
        let verdict = compare(&[survivor("f.rs:1:1: a")], &["f.rs:2:2: b".to_string()]);
        assert!(!verdict.passes());
        assert_eq!(verdict.unrecorded, vec!["f.rs:2:2: b".to_string()]);
        assert_eq!(verdict.fixed, vec!["f.rs:1:1: a".to_string()]);
    }

    /// The other direction, and it is a deliberate decision rather than an
    /// oversight: a recorded survivor that no longer survives means somebody
    /// closed the gap. Failing the run for that would punish the fix. It is
    /// reported so the stale line gets deleted, and it passes.
    #[test]
    fn a_recorded_survivor_that_no_longer_survives_still_passes() {
        let verdict = compare(&[survivor("f.rs:1:1: a")], &[]);
        assert!(verdict.passes());
        assert_eq!(verdict.fixed, vec!["f.rs:1:1: a".to_string()]);
    }

    #[test]
    fn a_run_matching_the_record_exactly_passes_with_nothing_to_say() {
        let verdict = compare(&[survivor("f.rs:1:1: a")], &["f.rs:1:1: a".to_string()]);
        assert_eq!(verdict, Verdict::default());
        assert!(verdict.passes());
    }

    #[test]
    fn a_failing_child_never_narrows_to_success() {
        assert_eq!(exit_code_byte(1), 1);
        assert_eq!(exit_code_byte(101), 101);
        // 0x100 truncates to 0 in a naive `as u8`, which would report success.
        assert_eq!(exit_code_byte(256), 1);
        // Windows likes wide status codes; they must not become 9 either.
        assert_eq!(exit_code_byte(0xC000_0409u32 as i32), 1);
        assert_eq!(exit_code_byte(-1), 1);
        // A child that says 0 is never routed here, but if it were, the gate's
        // contract still holds.
        assert_eq!(exit_code_byte(0), 1);
    }

    /// The digest is only worth printing if it moves when the tree does — and
    /// only worth *trusting* if it moves on a content change that leaves the
    /// mtime alone, since that is the exact case cargo itself is blind to and
    /// the reason this digest exists at all.
    #[test]
    fn the_tree_digest_moves_when_a_byte_does_even_with_the_mtime_held() {
        let scratch = std::env::temp_dir().join(format!(
            "xtask-digest-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let crate_dir = scratch.join(DIGESTED_ROOTS[0]).join("src");
        std::fs::create_dir_all(&crate_dir).expect("scratch tree");
        let file = crate_dir.join("thing.rs");
        std::fs::write(&file, b"fn a() {}\n").expect("write");

        let first = tree_digest(&scratch).expect("digest");
        assert_eq!(first.rs, 1, "one .rs file under the first digested root");
        assert_eq!(first.data, 0, "and nothing else in this scratch tree");
        let again = tree_digest(&scratch).expect("digest");
        assert!(
            first.same_as(&again),
            "the digest must be stable over the same bytes"
        );

        // The mtime is deliberately not restored: what is being shown is that
        // the digest does not depend on it. Cargo's fingerprint would miss this
        // edit; the digest must not.
        std::fs::write(&file, b"fn a() { panic!() }\n").expect("rewrite");
        let changed = tree_digest(&scratch).expect("digest");
        assert!(
            !first.same_as(&changed),
            "a changed byte must change the digest, or the pass line is naming a tree it cannot tell apart"
        );
        assert_eq!(
            first.what_moved(&changed),
            "remu64/src/thing.rs changed",
            "and it must say which file, not only that one did"
        );

        // A file appearing is a different tree too, and the count is what says so.
        std::fs::write(crate_dir.join("other.rs"), b"\n").expect("write");
        let grown = tree_digest(&scratch).expect("digest");
        assert_eq!(grown.rs, 2);
        assert_eq!(changed.what_moved(&grown), "remu64/src/other.rs appeared");

        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The digest must cover the generated authorities, not only the Rust.
    ///
    /// This is the defect the digest was measured to have: five test files read
    /// `remu64/tests/isa_surface.expected` at run time with
    /// `std::fs::read_to_string`, so the result of the gate's test step depends
    /// on its bytes — and a rewrite of it left the digest at
    /// `3fc7e4e43e23e2fe (293 .rs)`, unmoved, while the pass line said
    /// "unchanged across the run". Every assertion below fails if
    /// [`DIGESTED_EXTENSIONS`] goes back to `&["rs"]`, which is how this test
    /// was shown red before the widening that makes it green.
    ///
    /// A scratch tree rather than the real one, because the assertion is about
    /// *what the walk keeps*, and a test that has to edit the repository to
    /// observe that is a test nobody can run twice.
    #[test]
    fn the_digest_covers_the_generated_authorities_and_not_only_rust() {
        let scratch = std::env::temp_dir().join(format!(
            "xtask-authorities-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let tests = scratch.join("remu64").join("tests");
        let benches = scratch.join("remu64").join("benches");
        let samples = scratch.join("remu64-coverage").join("samples");
        // Build output, which must stay outside the digest even though the
        // extensions below are now digested everywhere else.
        let build_output = scratch.join("remu64").join("target").join("debug");
        for dir in [&tests, &benches, &samples, &build_output] {
            std::fs::create_dir_all(dir).expect("scratch tree");
        }
        std::fs::create_dir_all(scratch.join(".cargo")).expect("scratch tree");
        std::fs::create_dir_all(scratch.join(".githooks")).expect("scratch tree");

        let expected = tests.join("isa_surface.expected");
        std::fs::write(&expected, b"CODE64 Nop_rm16 Executes\n").expect("write");
        std::fs::write(tests.join("mutants.recorded"), b"file cpu.rs\n").expect("write");
        std::fs::write(benches.join("perf.recorded"), b"decode_share 0.41\n").expect("write");
        std::fs::write(samples.join("deep64.list"), b"kernel32.dll\n").expect("write");
        std::fs::write(scratch.join("remu64").join("Cargo.toml"), b"[package]\n").expect("write");
        std::fs::write(tests.join("thing.rs"), b"fn a() {}\n").expect("write");
        for rel in DIGESTED_FILES {
            let path = rel
                .split('/')
                .fold(scratch.clone(), |path, part| path.join(part));
            std::fs::write(&path, b"original\n").expect("write");
        }
        // Same name, same extension, under `target/`.
        std::fs::write(build_output.join("Cargo.lock"), b"stale\n").expect("write");

        let first = tree_digest(&scratch).expect("digest");
        assert_eq!(first.rs, 1, "one .rs file");
        assert_eq!(
            first.data,
            5 + DIGESTED_FILES.len(),
            "the five data inputs under the roots plus every path outside them; \
             {} were digested: {:?}",
            first.data,
            first.files
        );
        assert!(
            !first.files.iter().any(|(rel, _)| rel.contains("target/")),
            "nothing under `target/` may enter the digest, or the gate is \
             comparing build output with build output: {:?}",
            first.files
        );

        // The one that started this. Rewritten in place; the digest must move.
        std::fs::write(&expected, b"CODE64 Nop_rm16 NoArm\n").expect("rewrite");
        let after = tree_digest(&scratch).expect("digest");
        assert!(
            !first.same_as(&after),
            "rewriting the generated authority five test files read at run time \
             must move the digest — this is D1, measured on the real tree and not \
             hypothetical"
        );
        assert_eq!(
            first.what_moved(&after),
            "remu64/tests/isa_surface.expected changed",
            "and the message must name it"
        );
        assert_eq!(
            (after.rs, after.data),
            (first.rs, first.data),
            "a rewrite is not a new file, so the counts must not move"
        );

        // Every remaining input, one at a time, so no entry of either list is
        // carried by its neighbours.
        let mut previous = after;
        for rel in [
            "remu64/tests/mutants.recorded",
            "remu64/benches/perf.recorded",
            "remu64-coverage/samples/deep64.list",
            "remu64/Cargo.toml",
        ]
        .iter()
        .copied()
        .chain(DIGESTED_FILES.iter().copied())
        {
            let path = rel
                .split('/')
                .fold(scratch.clone(), |path, part| path.join(part));
            std::fs::write(&path, b"moved\n").expect("rewrite");
            let now = tree_digest(&scratch).expect("digest");
            assert!(
                !previous.same_as(&now),
                "{rel} decides what the gate reports and must be inside the digest"
            );
            assert_eq!(
                previous.what_moved(&now),
                format!("{rel} changed"),
                "and the tree-changed message must name {rel}"
            );
            previous = now;
        }

        // Build output moving is not the tree moving.
        std::fs::write(build_output.join("Cargo.lock"), b"rebuilt\n").expect("rewrite");
        let unbothered = tree_digest(&scratch).expect("digest");
        assert!(
            previous.same_as(&unbothered),
            "a rebuild rewrites `target/`, and a digest that noticed would call \
             every gate run a changed tree"
        );

        // And the count the messages print is the count of what was digested.
        assert_eq!(
            unbothered.counted(),
            format!("{} .rs + {} data files", unbothered.rs, unbothered.data)
        );
        assert_eq!(
            unbothered.rs + unbothered.data,
            unbothered.files.len(),
            "the printed count must be the set, or the fix has moved the lie \
             rather than removed it"
        );

        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The vendored crates are part of what the gate's result is about
    /// (task FUZZ fix round 1, review M4): `vendor/msvc-demangler`'s depth
    /// counter and `vendor/cpp_demangle`'s step budget are the only bound on
    /// what a hostile name costs, and each is a workspace member the suite
    /// builds and tests. A source file, the LLVM cases `test_llvm.rs`
    /// includes, and the committed `rdex.patch` each move the digest.
    #[test]
    fn the_vendored_crates_are_inside_the_digest() {
        let tree = tree_digest(&workspace_root()).expect("digesting the real workspace");
        for want in [
            "vendor/cpp_demangle/src/lib.rs",
            "vendor/cpp_demangle/src/ast.rs",
            "vendor/cpp_demangle/Cargo.toml",
            "vendor/msvc-demangler/src/lib.rs",
            "vendor/msvc-demangler/tests/llvm-cases/ms-basic.test",
            "vendor/msvc-demangler/Cargo.toml",
        ] {
            assert!(
                tree.files.iter().any(|(rel, _)| rel == want),
                "{want} is a vendored crate's input and is not in the digest"
            );
        }
        let scratch = std::env::temp_dir().join(format!(
            "xtask-vendor-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let src = scratch.join("vendor").join("some_crate").join("src");
        std::fs::create_dir_all(&src).expect("scratch tree");
        std::fs::write(src.join("lib.rs"), b"pub const BUDGET: u32 = 64;\n").expect("write");
        let patch = src.parent().expect("the crate").join("rdex.patch");
        std::fs::write(patch, b"--- a\n+++ b\n").expect("write");
        let first = tree_digest(&scratch).expect("digest");
        for (rel, bytes) in [
            (
                "vendor/some_crate/src/lib.rs",
                &b"pub const BUDGET: u32 = 0;\n"[..],
            ),
            ("vendor/some_crate/rdex.patch", &b"--- a\n+++ c\n"[..]),
        ] {
            let path = rel
                .split('/')
                .fold(scratch.clone(), |path, part| path.join(part));
            let before = tree_digest(&scratch).expect("digest");
            std::fs::write(&path, bytes).expect("rewrite");
            let after = tree_digest(&scratch).expect("digest");
            assert_eq!(
                before.what_moved(&after),
                format!("{rel} changed"),
                "a vendored crate rewritten mid-run must move the digest and be named"
            );
        }
        assert_eq!((first.rs, first.data), (1, 1));
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The same claim against the tree this repository actually has.
    ///
    /// The scratch test proves the walk keeps these kinds of file; this one
    /// proves the real paths are real — that `remu64/tests/isa_surface.expected`
    /// is spelled the way [`DIGESTED_EXTENSIONS`] expects and
    /// `.githooks/pre-push` is where [`DIGESTED_FILES`] looks. A list of exact
    /// paths rots silently otherwise, and a rotted entry is skipped without a
    /// word by design.
    #[test]
    fn the_real_trees_inputs_are_all_inside_the_digest() {
        let tree = tree_digest(&workspace_root()).expect("digesting the real workspace");
        for want in [
            "remu64/tests/isa_surface.expected",
            "remu64/tests/mutants.recorded",
            "remu64/benches/perf.recorded",
            "remu64-coverage/samples/deep64.list",
            "remu64-coverage/samples/deep32.list",
            "remu64/Cargo.toml",
            "xtask/Cargo.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            ".githooks/pre-push",
        ] {
            assert!(
                tree.files.iter().any(|(rel, _)| rel == want),
                "{want} decides what the gate reports and is not in the digest; \
                 digested {} files ({})",
                tree.files.len(),
                tree.counted()
            );
        }
        assert!(
            tree.rs > 0 && tree.data > 0,
            "both halves of {} must be non-empty on this tree",
            tree.counted()
        );
    }

    /// The codes a *test* produces must never be read as "the OS refused to
    /// start it", and the code the OS produces must never be read as a test
    /// result. Both directions, because only the second is the defect that bit
    /// this project and only the first would break every ordinary red gate.
    #[test]
    fn a_process_the_os_refused_to_start_is_not_a_failing_test() {
        // The one actually observed here: a mutation run whose 192 unstartable
        // mutants were scored `unviable` and reported clean.
        let dll_init = os_refused_to_start_it(0xC000_0142u32 as i32)
            .expect("STATUS_DLL_INIT_FAILED must be recognised");
        assert!(
            dll_init.contains("TMP/TEMP"),
            "the message must name the host condition to fix, got: {dll_init}"
        );
        assert!(os_refused_to_start_it(0xC000_0135u32 as i32).is_some());
        assert!(os_refused_to_start_it(0xC000_0017u32 as i32).is_some());
        // Any other NTSTATUS failure is still the OS terminating the process.
        assert!(os_refused_to_start_it(0xC000_0409u32 as i32).is_some());

        // And the ordinary exits a failing gate produces are left alone, or the
        // gate would start calling real red runs "nothing was measured" -- the
        // over-eager direction, which is worse than the gap it closes.
        assert!(os_refused_to_start_it(1).is_none());
        assert!(
            os_refused_to_start_it(101).is_none(),
            "libtest's failure code"
        );
        assert!(os_refused_to_start_it(0).is_none());
        assert!(os_refused_to_start_it(0x3FFF_FFFF).is_none());
    }

    // -----------------------------------------------------------------
    // `bench`
    // -----------------------------------------------------------------

    /// The checked-in performance record, as the tests see it. Read at compile
    /// time so a malformed record fails `cargo test` and not only the command
    /// that spends half a minute of measurement first.
    const PERF: &str = include_str!("../../remu64/benches/perf.recorded");

    fn perf() -> PerfRecord {
        parse_perf_record(PERF).expect("the checked-in performance record must parse")
    }

    /// The same reason `coverage_is_not_a_gate_step` exists, plus one of its
    /// own: this measurement is only meaningful on an idle machine, and a push
    /// gate runs whenever someone pushes.
    #[test]
    fn bench_is_not_a_gate_step() {
        assert!(
            !GATE.iter().any(|step| step.name == "bench"),
            "a benchmark wants an idle machine and produces a number, not a verdict \
             about the tree; it is a command someone runs"
        );
        assert!(
            !GATE.iter().any(|step| step.args.contains(&"bench")),
            "no gate step may invoke `cargo bench`"
        );
    }

    #[test]
    fn the_checked_in_performance_record_parses() {
        let record = perf();
        assert!(record.host.is_some());
        assert!(record.measured.is_some());
        assert!(!record.ratios.is_empty());
        assert!(!record.absolutes.is_empty());
    }

    /// The record and the code have to agree on which ratios exist, in both
    /// directions. A ratio the code computes and the record does not name has
    /// no expectation behind it; a ratio the record names and the code does not
    /// compute is a line no run can ever disagree with, which is the definition
    /// of a diary.
    #[test]
    fn every_ratio_is_recorded_and_every_recorded_ratio_is_computed() {
        let record = perf();
        for ratio in BENCH_RATIOS {
            assert!(
                record.ratio(ratio.name).is_some(),
                "`{}` is computed and not recorded",
                ratio.name
            );
        }
        for (name, _, _) in &record.ratios {
            assert!(
                BENCH_RATIOS.iter().any(|r| r.name == *name),
                "`{name}` is recorded and not computed"
            );
        }
    }

    /// Every workload a ratio is built out of must have an `absolute:` line,
    /// so the record says what the ratio was made of and not only what it came
    /// to.
    #[test]
    fn every_workload_a_ratio_needs_has_an_absolute() {
        let record = perf();
        for ratio in BENCH_RATIOS {
            for (name, _) in ratio.terms {
                assert!(
                    record.absolute(name).is_some(),
                    "`{}` needs the workload `{name}`, which has no `absolute:` line",
                    ratio.name
                );
            }
            assert!(
                record.absolute(ratio.over).is_some(),
                "`{}` divides by `{}`, which has no `absolute:` line",
                ratio.name,
                ratio.over
            );
        }
    }

    /// The recorded ratios have to be consistent with the recorded absolutes,
    /// or one of the two was edited without the other. The band is the ratio's
    /// own tolerance: they were taken in the same runs, so they cannot disagree
    /// by more than the noise that tolerance describes.
    #[test]
    fn the_recorded_ratios_follow_from_the_recorded_absolutes() {
        let record = perf();
        for ratio in BENCH_RATIOS {
            let mut numerator = 0.0;
            for (name, weight) in ratio.terms {
                numerator += weight * record.absolute(name).expect("checked above");
            }
            let implied = numerator / record.absolute(ratio.over).expect("checked above");
            let (recorded, tol) = record.ratio(ratio.name).expect("checked above");
            let drift = (implied - recorded) / recorded * 100.0;
            assert!(
                drift.abs() <= tol,
                "`{}`: the absolutes imply {implied:.4}, the record says {recorded:.4} \
                 ({drift:+.1}%, band {tol:.0}%). One of the two was edited without the other.",
                ratio.name
            );
        }
    }

    /// `+/-` and the `%` are not decoration. A bare number would read as an
    /// absolute band on a dimensionless quantity — a band a hundred times
    /// tighter than the one intended — so the parser refuses it rather than
    /// silently gating far harder than the record says.
    #[test]
    fn a_tolerance_without_a_percent_sign_is_refused() {
        let text = "host: h\nmeasured: m\nratio: r 0.5 +/- 4\n";
        let err = parse_perf_record(text).expect_err("must be refused");
        assert!(err.contains('%'), "{err}");
    }

    #[test]
    fn a_record_with_no_provenance_is_refused() {
        let err = parse_perf_record("ratio: r 0.5 +/- 4%\n").expect_err("must be refused");
        assert!(err.contains("host"), "{err}");
        let err = parse_perf_record("host: h\nratio: r 0.5 +/- 4%\n").expect_err("must be refused");
        assert!(err.contains("measured"), "{err}");
    }

    #[test]
    fn a_duplicated_entry_is_refused() {
        let head = "host: h\nmeasured: m\n";
        let err = parse_perf_record(&format!("{head}absolute: a 1.0\nabsolute: a 2.0\n"))
            .expect_err("must be refused");
        assert!(err.contains("already"), "{err}");
        let err = parse_perf_record(&format!("{head}ratio: r 1.0 +/- 4%\nratio: r 2.0 +/- 4%\n"))
            .expect_err("must be refused");
        assert!(err.contains("already"), "{err}");
    }

    #[test]
    fn an_unknown_key_in_the_record_is_refused() {
        let err = parse_perf_record("host: h\nmeasured: m\nabsolut: a 1.0\n")
            .expect_err("must be refused");
        assert!(err.contains("unknown key"), "{err}");
    }

    #[test]
    fn a_record_that_does_not_say_which_engine_it_measured_is_refused() {
        let err = parse_perf_record("host: h\nmeasured: m\nabsolute: a 1.0\n")
            .expect_err("must be refused");
        assert!(err.contains("engine-digest"), "{err}");
    }

    /// **The check task 111 exists to leave behind.**
    ///
    /// `cargo xtask bench` is not a gate step and should not become one — it
    /// wants an idle host. So nothing ran it after `a924d90` changed five files
    /// under `remu64/src`, and the record went on describing an engine that was
    /// four commits old while every gate in this workspace stayed green. This
    /// test is the part of that instrument that costs nothing and needs no idle
    /// machine: it cannot say whether a number moved, and it refuses to let the
    /// question go unasked.
    #[test]
    fn the_performance_record_describes_the_engine_that_is_checked_in() {
        let workspace = workspace_root();
        let (hash, files) = engine_digest(&workspace).expect("digesting remu64/src");
        assert!(
            files > 20,
            "the walk found only {files} .rs files under {ENGINE_SOURCE_ROOT}; a scan that found nothing to scan proves nothing"
        );
        let (was, was_files) = perf()
            .engine_digest
            .expect("the parser refuses a record without one");
        assert_eq!(
            (hash, files),
            (was, was_files),
            "{ENGINE_SOURCE_ROOT} has moved since {PERF_RECORD_PATH} was taken: the record carries {was:016x} over {was_files} files and the tree now digests {hash:016x} over {files} files. Nothing else here notices that, because the only instrument that measures the engine's speed is not a gate step and wants an idle host. There are exactly two honest answers, and both are edits to {PERF_RECORD_PATH}: run `cargo xtask bench` on an idle machine and move the `absolute:` and `ratio:` lines with the measurement that moved them, or — if you have decided this change cannot move a number — write the new digest in with a `note:` saying the record was not re-taken and why. The line to paste is `{}`.",
            engine_digest_line(&workspace).expect("digesting remu64/src")
        );
    }

    /// The digest has to be blind to the thing this repository does most of and
    /// awake to the thing it is watching for. Both halves in one test, because
    /// either alone is a check that passes for the wrong reason.
    #[test]
    fn the_engine_digest_ignores_a_comment_and_sees_a_line_of_code() {
        let scratch = std::env::temp_dir().join(format!(
            "xtask-engine-digest-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let src = scratch.join("remu64").join("src");
        std::fs::create_dir_all(&src).expect("scratch tree");
        let file = src.join("thing.rs");

        std::fs::write(&file, b"/// A thing.\nfn a() -> u32 {\n    1\n}\n").expect("write");
        let (first, files) = engine_digest(&scratch).expect("digest");
        assert_eq!(files, 1);

        std::fs::write(
            &file,
            b"/// A thing, described at length.\n// and an ordinary comment\n\nfn a() -> u32 {\n        1\n}\n",
        )
        .expect("rewrite");
        let (commented, _) = engine_digest(&scratch).expect("digest");
        assert_eq!(
            first, commented,
            "prose and indentation must not ask for a measurement on an idle host"
        );

        std::fs::write(&file, b"/// A thing.\nfn a() -> u32 {\n    2\n}\n").expect("rewrite");
        let (changed, _) = engine_digest(&scratch).expect("digest");
        assert_ne!(
            first, changed,
            "a changed line of code is exactly what this digest is for"
        );

        // A file appearing is a different engine, and the count is what says so
        // even if the hash were to collide.
        std::fs::write(src.join("other.rs"), b"fn b() {}\n").expect("write");
        let (_, grown) = engine_digest(&scratch).expect("digest");
        assert_eq!(grown, 2);

        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// The entries of [`PROSE_COUNTED_FILES`] that a checkout is allowed not to
    /// have. `CLAUDE.md` is `.gitignore`d, so it is present in a working
    /// checkout and absent from a worktree — and it is still the single most
    /// likely place for a hand-counted number to rot, so it is checked where it
    /// exists rather than dropped from the list.
    const PROSE_COUNTED_OPTIONAL: &[&str] = &["CLAUDE.md"];

    /// The prose this workspace checks its own counts against.
    ///
    /// **Not `docs/`.** `docs/plans/production.md` is a queue and a history, and
    /// this project's style is to quote a defect verbatim rather than edit it away
    /// — the row that recorded the stale "28: 18 and 10" wording *as the thing that
    /// was wrong* would be flagged by a scanner that cannot tell a quotation from a
    /// claim. A list of the files that *assert* counts, rather than a walk of
    /// everything that mentions one, is the difference.
    const PROSE_COUNTED_FILES: &[&str] = &[
        "CLAUDE.md",
        "README.md",
        "README.ru.md",
        "remu64/tests/mutants.recorded",
        "remu64/benches/perf.recorded",
        "xtask/src/main.rs",
    ];

    /// How far back from a name a numeral may sit and still be read as counting it.
    ///
    /// Thirty characters, which is about four words. Wide enough to reach across
    /// the one or two words prose puts between a number and the thing it counts —
    /// "18 штук `…`", "19 of the `…`" — and narrow enough that an unrelated number
    /// in the previous sentence is not read as a claim. The cost of getting this
    /// wrong in the wide direction is a false failure on a true document, which is
    /// the expensive kind.
    const COUNTED_CLAIM_REACH: usize = 30;

    /// English number words this scanner reads, because a count written out is
    /// still a count and `mutants.recorded` wrote "twenty-two" for twenty-nine.
    const NUMBER_WORDS: &[(&str, usize)] = &[
        ("one", 1),
        ("two", 2),
        ("three", 3),
        ("four", 4),
        ("five", 5),
        ("six", 6),
        ("seven", 7),
        ("eight", 8),
        ("nine", 9),
        ("ten", 10),
        ("eleven", 11),
        ("twelve", 12),
        ("thirteen", 13),
        ("fourteen", 14),
        ("fifteen", 15),
        ("sixteen", 16),
        ("seventeen", 17),
        ("eighteen", 18),
        ("nineteen", 19),
        ("twenty", 20),
        ("twenty-one", 21),
        ("twenty-two", 22),
        ("twenty-three", 23),
        ("twenty-four", 24),
        ("twenty-five", 25),
        ("twenty-six", 26),
        ("twenty-seven", 27),
        ("twenty-eight", 28),
        ("twenty-nine", 29),
        ("thirty", 30),
    ];

    /// Whether `c` may stand immediately before a numeral that counts something.
    ///
    /// The point of the rule is `REMU64_REQUIRE_AVX512F=1`: `512` and `1` are both
    /// runs of digits in a line that is *about* the strict-mode variables, and
    /// neither is counting them. A numeral that counts is preceded by a space or by
    /// markdown emphasis, never by `=` or by a letter.
    fn numeral_may_open_here(c: char) -> bool {
        c.is_whitespace() || matches!(c, '(' | '*' | '[' | '«' | '"' | '`')
    }

    /// Characters a claim does not reach back across.
    ///
    /// Without these the scan is wrong on exactly the documents it has to read.
    /// A markdown table puts "sets all ten. |" immediately before the next
    /// row's variable name, and a coverage row puts "89.1% |" there;
    /// [`ORACLE_STRICT_ENV`] itself puts one entry's value and its comma before
    /// the next entry's name. None of those numbers counts anything, and all
    /// three sit well inside [`COUNTED_CLAIM_REACH`]. A numeral that counts a
    /// thing is in the same clause as the thing.
    const CLAIM_STOPS: &[char] = &['.', '|', ';', ')', ',', '!', '?'];

    /// The value of the last numeral in `window`, if it has one.
    ///
    /// `window` is the text immediately before a name, so the *last* numeral is the
    /// nearest one — "28: 18 штук" is a claim about 18 and a claim about 28, and
    /// the one adjacent to the name is the one this reads.
    fn last_counted_numeral(window: &str) -> Option<usize> {
        let chars: Vec<char> = window.chars().collect();
        let mut end = chars.len();
        while end > 0 {
            // A word, right-to-left: skip what is not part of one, then take
            // it — and give up the moment the skip leaves the clause, because
            // a number in the previous cell or the previous entry is not
            // counting what this one names.
            while end > 0 && !chars[end - 1].is_alphanumeric() {
                if CLAIM_STOPS.contains(&chars[end - 1]) {
                    return None;
                }
                end -= 1;
            }
            if end == 0 {
                return None;
            }
            let mut start = end;
            while start > 0 && (chars[start - 1].is_alphanumeric() || chars[start - 1] == '-') {
                start -= 1;
            }
            let word: String = chars[start..end].iter().collect();
            let word = word.trim_matches('-').to_ascii_lowercase();
            let opens = start == 0 || numeral_may_open_here(chars[start - 1]);
            if opens {
                if let Ok(value) = word.parse::<usize>() {
                    return Some(value);
                }
                if let Some((_, value)) = NUMBER_WORDS.iter().find(|(w, _)| *w == word) {
                    return Some(*value);
                }
            }
            end = start;
        }
        None
    }

    /// Every "<numeral> … <name>" in `text`: what it claims, and where.
    ///
    /// Returns `(byte offset of the name, claimed count)` for each occurrence of
    /// `name` that has a numeral within [`COUNTED_CLAIM_REACH`] characters before
    /// it. An occurrence with no numeral in reach is not a claim and is not
    /// returned — prose is allowed to name a thing without counting it, and the
    /// fix for a stale count is usually to stop printing one.
    fn counted_claims(text: &str, name: &str) -> Vec<(usize, usize)> {
        let mut claims = Vec::new();
        let mut from = 0usize;
        while let Some(offset) = text[from..].find(name) {
            let at = from + offset;
            let before = &text[..at];
            let reach: String = before
                .chars()
                .rev()
                .take(COUNTED_CLAIM_REACH)
                .collect::<Vec<char>>()
                .into_iter()
                .rev()
                .collect();
            if let Some(value) = last_counted_numeral(&reach) {
                claims.push((at, value));
            }
            from = at + name.len();
        }
        claims
    }

    /// Which line of `text` the byte at `offset` is on, counting from 1.
    fn line_of(text: &str, offset: usize) -> usize {
        text[..offset].bytes().filter(|b| *b == b'\n').count() + 1
    }

    /// The strict-mode variable families and how many of each [`ORACLE_STRICT_ENV`]
    /// actually holds — derived, which is the whole point.
    fn strict_env_families() -> Vec<(String, usize)> {
        let remu64 = "REMU64_REQUIRE_";
        let rdex = "RDEX_REQUIRE_";
        vec![remu64, rdex]
            .into_iter()
            .map(|family| {
                let count = ORACLE_STRICT_ENV
                    .iter()
                    .filter(|(key, _)| key.starts_with(family))
                    .count();
                (family.to_string(), count)
            })
            .collect()
    }

    /// **A number in a paragraph, claiming to count something a command can
    /// count for itself.**
    ///
    /// `xtask` already has a test that derives [`ORACLE_STRICT_ENV`] from the
    /// sources rather than from prose. What it could not do is stop the prose
    /// from printing a different number beside it, and the prose has now done
    /// that three times: `mutants.recorded`'s header said the list held
    /// twenty-two when it held twenty-nine, and both READMEs printed a total
    /// and a split that were a wave out of date — in the same sentence that
    /// tells the reader not to hand-count it there.
    ///
    /// **What this can and cannot see.** It reads a numeral that sits within
    /// [`COUNTED_CLAIM_REACH`] characters before a family's name and holds it
    /// to the derived count. A sentence that says "the list holds twenty-two"
    /// without naming the family is not caught, and neither is a number in a
    /// file outside [`PROSE_COUNTED_FILES`]. It is a lint against the shape the
    /// mistake has actually taken three times, not a proof that no prose lies.
    #[test]
    fn no_prose_number_claims_to_count_the_strict_mode_variables() {
        let workspace = workspace_root();
        let families = strict_env_families();
        let total = ORACLE_STRICT_ENV.len();
        assert!(
            families.iter().all(|(_, count)| *count > 0),
            "both families must be derivable, or this test is checking prose against zero"
        );

        let mut scanned = 0usize;
        let mut mentions = 0usize;
        let mut offences = Vec::new();
        for rel in PROSE_COUNTED_FILES {
            let path = rel
                .split('/')
                .fold(workspace.clone(), |acc, part| acc.join(part));
            let text = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                // `CLAUDE.md` is in `.gitignore`. It is where a working
                // checkout keeps its instructions, it is where this count is
                // most often written, and a fresh clone or a worktree does not
                // have one. Listing it and skipping it when it is absent checks
                // it wherever it exists rather than not checking it anywhere.
                Err(_) if PROSE_COUNTED_OPTIONAL.contains(rel) => continue,
                Err(e) => panic!("{rel} is in PROSE_COUNTED_FILES and unreadable: {e}"),
            };
            scanned += 1;
            for (family, count) in &families {
                mentions += text.matches(family.as_str()).count();
                for (at, claimed) in counted_claims(&text, family) {
                    if claimed != *count && claimed != total {
                        offences.push(format!(
                            "{rel}:{}: reads as a claim that there are {claimed} of `{family}*`, and ORACLE_STRICT_ENV holds {count} of that family, {total} in all",
                            line_of(&text, at)
                        ));
                    }
                }
            }
        }

        assert!(
            scanned + PROSE_COUNTED_OPTIONAL.len() >= PROSE_COUNTED_FILES.len(),
            "only {scanned} of {} prose files were readable, and at most {} of them may be absent",
            PROSE_COUNTED_FILES.len(),
            PROSE_COUNTED_OPTIONAL.len()
        );
        assert!(
            mentions > 0,
            "no file in PROSE_COUNTED_FILES names either family, so this scan read nothing it could have judged. **Zero *claims* is the right answer and is not asserted here**: the fix this lint recommends is to stop printing the number, and a clean checkout without CLAUDE.md currently prints none. What has to be true for the scan to mean anything is that it found the names at all, and the unit tests below are where the matcher is shown to work on text that does count."
        );
        assert!(
            offences.is_empty(),
            "{} prose number(s) count something this workspace derives, and disagree with it. The fix is to take the number out of the sentence, not to correct it: ORACLE_STRICT_ENV is the list, and a paragraph that repeats its length is a second copy that nothing re-takes.\n{}",
            offences.len(),
            offences.join("\n")
        );
    }

    /// The scanner has to read a count that is one word away from the name it
    /// counts, because that is the form the live defect took — in Russian, with
    /// a classifier between the numeral and the name.
    #[test]
    fn a_count_separated_from_the_name_by_a_word_is_still_a_claim() {
        let family = format!("REMU64{}", "_REQUIRE_");
        let text = format!("(**28**: 18 штук `{family}*` для возможностей");
        assert_eq!(
            counted_claims(&text, &family),
            vec![(text.find(&family).expect("present"), 18)]
        );
    }

    /// And the first thing it must not do: read a digit that is part of a name
    /// as a count of the names around it.
    #[test]
    fn a_digit_inside_a_variable_name_is_not_a_count() {
        let family = format!("REMU64{}", "_REQUIRE_");
        let text = format!("`{family}AVX=1` / `{family}AVX512F=1` / `..._MODE32`");
        let claims = counted_claims(&text, &family);
        assert_eq!(claims, Vec::new(), "{claims:?}");
    }

    /// Prose is allowed to name a thing without counting it — that is the fix
    /// this lint recommends, so it had better not be an offence.
    #[test]
    fn naming_a_family_without_a_number_is_not_a_claim() {
        let family = format!("RDEX{}", "_REQUIRE_");
        let text = format!("every strict-mode variable set (`{family}*` for the oracles)");
        assert_eq!(counted_claims(&text, &family), Vec::new());
    }

    /// A number written out is still a number, which is how the twenty-two got
    /// in.
    #[test]
    fn a_count_written_as_a_word_is_read_as_one() {
        let family = format!("RDEX{}", "_REQUIRE_");
        let text = format!("plus ten `{family}*` for the host oracles");
        assert_eq!(
            counted_claims(&text, &family),
            vec![(text.find(&family).expect("present"), 10)]
        );
        let stale = format!("the strict-mode list holds twenty-two `{family}*`");
        assert_eq!(
            counted_claims(&stale, &family),
            vec![(stale.find(&family).expect("present"), 22)]
        );
    }

    // ---- the census record and the README cells that quote it ---------

    /// The record the READMEs' census numbers are held to. Written by the
    /// three censuses, one `[section]` each, under `REMU64_CENSUS_BLESS=1`
    /// (the differential census) and `RDEX_CENSUS_BLESS=1` (`rdex`'s
    /// structure and API censuses); each census checks its own section
    /// against what it measured on every other run. The gate's tree digest
    /// covers it like every `.recorded` file.
    const CENSUS_RECORD_PATH: &str = "remu64/tests/census.recorded";

    /// The prose that quotes the record, through
    /// `<!-- census:key -->value<!-- /census -->` markers. Both carry the
    /// same keys: a number one README quotes and the other does not is a
    /// translation that has drifted.
    const CENSUS_QUOTING_FILES: &[&str] = &["README.md", "README.ru.md"];

    const CENSUS_MARKER_OPEN: &str = "<!-- census:";
    const CENSUS_MARKER_CLOSE: &str = "<!-- /census -->";

    /// Whether `value` is a number the way the record and the cells spell
    /// one: digits, with at most one `.` decimal point.
    fn is_census_number(value: &str) -> bool {
        let mut parts = value.split('.');
        let whole = parts.next().unwrap_or("");
        let fraction = parts.next();
        parts.next().is_none()
            && !whole.is_empty()
            && whole.bytes().all(|b| b.is_ascii_digit())
            && fraction.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
    }

    /// Whether `value` is an ISO date, which is what a `measured:` line holds.
    fn is_iso_date(value: &str) -> bool {
        let bytes = value.as_bytes();
        bytes.len() == 10
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| matches!(i, 4 | 7) || b.is_ascii_digit())
    }

    /// The record's keys and values, every section flattened into one map —
    /// a README marker names a key alone, so a key may live in one section
    /// only. A section's `measured:` date is exposed as `<section>_measured`
    /// with the section's hyphens made underscores, so prose can quote the
    /// date a section was taken on and be held to it.
    ///
    /// The writers have their own parser (`remu64/tests/census_record/`);
    /// this one is deliberately separate, so the checker and the writers do
    /// not share a bug.
    fn parse_census_record(
        text: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, String> {
        let mut values = std::collections::BTreeMap::new();
        let mut section: Option<String> = None;
        for (index, raw) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                let name = name.trim();
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
                    return Err(format!(
                        "line {line_no}: `[{name}]` is not a section name (lowercase words joined by `-`)"
                    ));
                }
                section = Some(name.to_string());
                continue;
            }
            let Some(current) = section.as_deref() else {
                return Err(format!(
                    "line {line_no}: `{line}` sits before any `[section]` header, so no census owns it"
                ));
            };
            let Some((key, value)) = line.split_once(':') else {
                return Err(format!("line {line_no}: `{line}` is not `key: value`"));
            };
            let (key, value) = (key.trim(), value.trim());
            let (key, ok) = if key == "measured" {
                (
                    format!("{}_measured", current.replace('-', "_")),
                    is_iso_date(value),
                )
            } else {
                (key.to_string(), is_census_number(value))
            };
            if !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(format!(
                    "line {line_no}: `{key}` is not a snake_case key, so no README marker could name it"
                ));
            }
            if !ok {
                return Err(format!(
                    "line {line_no}: `{key}: {value}` is not a number a README cell spells (digits with at most one decimal point; `measured:` takes an ISO date)"
                ));
            }
            if values.insert(key.clone(), value.to_string()).is_some() {
                return Err(format!(
                    "line {line_no}: `{key}` appears twice; a README marker names a key alone, so a key belongs to one section"
                ));
            }
        }
        Ok(values)
    }

    /// One `<!-- census:key -->value<!-- /census -->` marker, and where.
    #[derive(Debug, PartialEq, Eq)]
    struct CensusQuote {
        line: usize,
        key: String,
        value: String,
    }

    /// Every marker in `text`, or the lines whose markers are malformed.
    fn census_quotes(text: &str) -> Result<Vec<CensusQuote>, Vec<String>> {
        let mut quotes = Vec::new();
        let mut malformed = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line_no = index + 1;
            let mut rest = line;
            while let Some(at) = rest.find(CENSUS_MARKER_OPEN) {
                let after_open = &rest[at + CENSUS_MARKER_OPEN.len()..];
                let Some(key_end) = after_open.find(" -->") else {
                    malformed.push(format!(
                        "line {line_no}: a `{CENSUS_MARKER_OPEN}` with no ` -->` closing the key"
                    ));
                    break;
                };
                let key = after_open[..key_end].trim();
                let after_key = &after_open[key_end + " -->".len()..];
                let Some(value_end) = after_key.find(CENSUS_MARKER_CLOSE) else {
                    malformed.push(format!(
                        "line {line_no}: marker `{key}` has no `{CENSUS_MARKER_CLOSE}` on its line"
                    ));
                    break;
                };
                let value = after_key[..value_end].trim();
                if value.contains(CENSUS_MARKER_OPEN) {
                    malformed.push(format!(
                        "line {line_no}: marker `{key}` opens again before it closes"
                    ));
                    break;
                }
                quotes.push(CensusQuote {
                    line: line_no,
                    key: key.to_string(),
                    value: value.to_string(),
                });
                rest = &after_key[value_end + CENSUS_MARKER_CLOSE.len()..];
            }
        }
        if malformed.is_empty() {
            Ok(quotes)
        } else {
            Err(malformed)
        }
    }

    /// `cell` with every marker's key and value removed, so that what is
    /// left is the prose around the numbers.
    fn without_census_markers(cell: &str) -> String {
        let mut out = String::new();
        let mut rest = cell;
        while let Some(at) = rest.find(CENSUS_MARKER_OPEN) {
            out.push_str(&rest[..at]);
            match rest[at..].find(CENSUS_MARKER_CLOSE) {
                Some(end) => rest = &rest[at + end + CENSUS_MARKER_CLOSE.len()..],
                None => {
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// The numerals in `cell` that stand outside every marker: a run of
    /// digits, with `.` or `,` allowed between digits, that opens where a
    /// counting numeral may ([`numeral_may_open_here`]) — so `x86`, `remu64`
    /// and `P1.15` are words and `2283` is a number.
    fn bare_census_numerals(cell: &str) -> Vec<String> {
        let chars: Vec<char> = without_census_markers(cell).chars().collect();
        let mut found = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            if !chars[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_digit()
                    || (matches!(chars[i], '.' | ',')
                        && i + 1 < chars.len()
                        && chars[i + 1].is_ascii_digit()))
            {
                i += 1;
            }
            let opens = start == 0 || numeral_may_open_here(chars[start - 1]);
            let closes = i == chars.len() || !chars[i].is_alphanumeric();
            if opens && closes {
                found.push(chars[start..i].iter().collect());
            }
        }
        found
    }

    /// A README value as the record spells it: the Russian README writes a
    /// decimal comma (`94,4`), and that is the same number.
    fn census_value_as_recorded(value: &str) -> String {
        value.replace(',', ".")
    }

    /// The cells of a markdown table row, outer pipes dropped.
    fn table_cells(line: &str) -> Vec<&str> {
        let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
        inner.split('|').map(str::trim).collect()
    }

    /// What is wrong with `text`'s quotes of `record`, and the keys it quotes.
    ///
    /// Three shapes, each named with the file and line so a reader can go
    /// straight to the cell: a marker naming a key the record does not hold;
    /// a marker whose value is not the record's — the stale cell, with both
    /// numbers in the message; and, in a census table row, a number in the
    /// Measured or Ready cell that sits outside every marker, which is a
    /// number nothing re-takes. The third is scoped to those two cells of
    /// rows that carry a marker: the What cell names things (`64-bit`, `2×2`)
    /// and the Printed-by cell is a command, and neither is a measurement.
    fn census_offences(
        rel: &str,
        text: &str,
        record: &std::collections::BTreeMap<String, String>,
    ) -> (BTreeSet<String>, Vec<String>) {
        let mut offences = Vec::new();
        let mut quoted = BTreeSet::new();
        match census_quotes(text) {
            Err(malformed) => {
                offences.extend(malformed.into_iter().map(|m| format!("{rel}:{m}")));
            }
            Ok(quotes) => {
                for quote in quotes {
                    quoted.insert(quote.key.clone());
                    match record.get(&quote.key) {
                        None => offences.push(format!(
                            "{rel}:{}: marker `{}` names a key {CENSUS_RECORD_PATH} does not hold. The record's keys are: {}",
                            quote.line,
                            quote.key,
                            record.keys().cloned().collect::<Vec<_>>().join(", ")
                        )),
                        Some(recorded) if census_value_as_recorded(&quote.value) != *recorded => {
                            offences.push(format!(
                                "{rel}:{}: `{}` is {} in the README and {recorded} in {CENSUS_RECORD_PATH}. The record is what the census measured; the cell is prose. Move the cell onto the record, or — if the record is the stale one — re-take it with the section's BLESS command and commit both.",
                                quote.line, quote.key, quote.value
                            ));
                        }
                        Some(_) => {}
                    }
                }
            }
        }
        for (index, line) in text.lines().enumerate() {
            if !line.trim_start().starts_with('|') || !line.contains(CENSUS_MARKER_OPEN) {
                continue;
            }
            let cells = table_cells(line);
            let what = cells.first().copied().unwrap_or("");
            for (label, cell) in [("Measured", cells.get(1)), ("Ready", cells.get(2))] {
                let Some(cell) = cell else { continue };
                for numeral in bare_census_numerals(cell) {
                    offences.push(format!(
                        "{rel}:{}: `{numeral}` in the {label} cell of the row {what} is a number outside any census marker, so nothing re-takes it. Put it in the record under a key and wrap it as `{CENSUS_MARKER_OPEN}key -->{numeral}{CENSUS_MARKER_CLOSE}`, or take it out of the row.",
                        index + 1
                    ));
                }
            }
        }
        (quoted, offences)
    }

    /// **The README's census numbers are the record's, and nothing else.**
    ///
    /// Both READMEs quote what the three censuses print — the CODE64 and
    /// CODE32 partitions, the Mode32 counts, the hand-written population, the
    /// PE and minidump structure counts, the API shim counts — and until
    /// hardening wave 5 they quoted them as prose. Prose ages: the Russian
    /// README said `89,1%` of the shims were called while the English one
    /// said `89.7%`, and no test could say which was the measurement. Now
    /// every such number is a `<!-- census:key -->value<!-- /census -->`
    /// marker over `remu64/tests/census.recorded`, which the censuses write
    /// and check, and this test holds the markers to the record.
    ///
    /// Red on: a marker whose value is not the record's (naming the key and
    /// both values); a marker naming a key the record lacks; a number in the
    /// Measured or Ready cell of a census table row that sits outside every
    /// marker; a key one README quotes and the other does not; a record key
    /// no README quotes (a diary line — the number has a floor in its census,
    /// and the record is for what the READMEs say). Dates (`*_measured`) may
    /// go unquoted.
    #[test]
    fn the_readme_numbers_are_the_recorded_ones() {
        let workspace = workspace_root();
        let read = |rel: &str| -> String {
            let path = rel
                .split('/')
                .fold(workspace.clone(), |acc, part| acc.join(part));
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{rel} is unreadable: {e}"))
        };
        let record = parse_census_record(&read(CENSUS_RECORD_PATH))
            .unwrap_or_else(|e| panic!("{CENSUS_RECORD_PATH}: {e}"));
        assert!(
            record.keys().any(|k| !k.ends_with("_measured")),
            "{CENSUS_RECORD_PATH} holds no number, so there is nothing to hold the READMEs to; take it with the three censuses' BLESS commands"
        );

        let mut offences = Vec::new();
        let mut quoted_by: Vec<(&str, BTreeSet<String>)> = Vec::new();
        for rel in CENSUS_QUOTING_FILES {
            let text = read(rel);
            let (quoted, found) = census_offences(rel, &text, &record);
            assert!(
                !quoted.is_empty(),
                "{rel} carries no census marker this test can read, so it would be checking nothing about it:\n{}",
                found.join("\n")
            );
            offences.extend(found);
            quoted_by.push((rel, quoted));
        }

        let (first, first_keys) = &quoted_by[0];
        for (rel, keys) in &quoted_by[1..] {
            let only_here: Vec<&String> = keys.difference(first_keys).collect();
            let only_there: Vec<&String> = first_keys.difference(keys).collect();
            if !only_here.is_empty() || !only_there.is_empty() {
                offences.push(format!(
                    "{rel} and {first} do not quote the same keys — the translation has drifted. Only in {rel}: {only_here:?}; only in {first}: {only_there:?}"
                ));
            }
        }
        let unquoted: Vec<&String> = record
            .keys()
            .filter(|k| !k.ends_with("_measured") && !first_keys.contains(*k))
            .collect();
        if !unquoted.is_empty() {
            offences.push(format!(
                "{CENSUS_RECORD_PATH} holds {unquoted:?}, which no README quotes. The record is for the numbers the READMEs say; a number with no reader has its floor in its census, and a line here is a diary."
            ));
        }

        assert!(
            offences.is_empty(),
            "{} README census number(s) are not the record's:\n{}",
            offences.len(),
            offences.join("\n")
        );
    }

    fn census_record_of(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    /// Rule 3 for the cell: one number moved in the README and not in the
    /// record, and the red names the key and both values.
    #[test]
    fn a_readme_cell_that_left_the_record_is_red_naming_the_key_and_both_values() {
        let record = census_record_of(&[("code64_covered", "2283"), ("code64_total", "2418")]);
        let readme = "| **64-bit ISA** | <!-- census:code64_covered -->2290<!-- /census --> covered of <!-- census:code64_total -->2418<!-- /census --> | `██████████` | cmd |\n";
        let (quoted, offences) = census_offences("README.md", readme, &record);
        assert_eq!(quoted.len(), 2);
        assert_eq!(offences.len(), 1, "{offences:?}");
        let red = &offences[0];
        assert!(red.starts_with("README.md:1:"), "{red}");
        assert!(
            red.contains("`code64_covered` is 2290 in the README and 2283 in"),
            "{red}"
        );
    }

    /// Rule 3 for the row: a number in the Measured or Ready cell of a census
    /// row that no marker wraps is a number nothing re-takes.
    #[test]
    fn a_bare_number_in_a_census_row_is_red_and_the_what_cell_is_not_scanned() {
        let record = census_record_of(&[("api_population", "174"), ("api_called_pct", "89.7")]);
        let row = "| **rdex shims, 2×2 of x86-64** | <!-- census:api_population -->174<!-- /census --> registered · 18 called by nothing | `█████████░` <!-- census:api_called_pct -->89.7<!-- /census -->% (was 89.1%) | `RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex` |\n";
        let (_, offences) = census_offences("README.md", row, &record);
        assert_eq!(offences.len(), 2, "{offences:?}");
        assert!(
            offences[0].contains("`18` in the Measured cell"),
            "{}",
            offences[0]
        );
        assert!(
            offences[1].contains("`89.1` in the Ready cell"),
            "{}",
            offences[1]
        );
        assert!(
            offences
                .iter()
                .all(|o| !o.contains("`2`") && !o.contains("`64`") && !o.contains("`1`")),
            "{offences:?}"
        );
    }

    #[test]
    fn a_marker_naming_a_key_the_record_lacks_is_red() {
        let record = census_record_of(&[("code64_covered", "2283")]);
        let (_, offences) = census_offences(
            "README.ru.md",
            "<!-- census:code64_coverd -->2283<!-- /census -->",
            &record,
        );
        assert_eq!(offences.len(), 1, "{offences:?}");
        assert!(
            offences[0].contains("marker `code64_coverd` names a key"),
            "{}",
            offences[0]
        );
        assert!(offences[0].contains("code64_covered"), "{}", offences[0]);
    }

    #[test]
    fn a_marker_left_open_is_red_rather_than_ignored() {
        let record = census_record_of(&[("a", "1")]);
        let (_, offences) = census_offences("README.md", "<!-- census:a -->1", &record);
        assert_eq!(offences.len(), 1, "{offences:?}");
        assert!(
            offences[0].contains("no `<!-- /census -->`"),
            "{}",
            offences[0]
        );
    }

    /// The Russian README writes `94,4%`; the record writes `94.4`.
    #[test]
    fn the_russian_decimal_comma_is_the_recorded_number() {
        let record = census_record_of(&[("code64_covered_pct", "94.4")]);
        let (_, offences) = census_offences(
            "README.ru.md",
            "| a | b | `██████████` (<!-- census:code64_covered_pct -->94,4<!-- /census -->% покрыто) | c |",
            &record,
        );
        assert_eq!(offences, Vec::<String>::new());
    }

    #[test]
    fn a_number_glued_to_a_word_is_a_word() {
        assert_eq!(
            bare_census_numerals("x86-64 remu64 P1.15 `██████████`"),
            Vec::<String>::new()
        );
        assert_eq!(
            bare_census_numerals("2283 covered · 0 uncovered of 2418"),
            ["2283", "0", "2418"]
        );
        assert_eq!(
            bare_census_numerals("(94.4% covered, 5,6% argued)"),
            ["94.4", "5,6"]
        );
        assert_eq!(
            bare_census_numerals("<!-- census:k -->2283<!-- /census --> covered · 135 exempt"),
            ["135"]
        );
    }

    #[test]
    fn the_record_parser_reads_sections_dates_and_numbers_and_refuses_the_rest() {
        let text = "# preamble\n\n[differential-census]\nmeasured: 2026-09-18\ncode64_covered: 2283\ncode64_covered_pct: 94.4\n\n[api-census]\nmeasured: 2026-09-19\napi_population: 174\n";
        let record = parse_census_record(text).expect("parses");
        assert_eq!(record["code64_covered"], "2283");
        assert_eq!(record["code64_covered_pct"], "94.4");
        assert_eq!(record["differential_census_measured"], "2026-09-18");
        assert_eq!(record["api_census_measured"], "2026-09-19");
        assert_eq!(record["api_population"], "174");

        let refused = [
            ("a: 1\n", "before any"),
            ("[a]\nx: 1\n[b]\nx: 2\n", "appears twice"),
            ("[a]\nX: 1\n", "not a snake_case key"),
            ("[a]\nx: one\n", "not a number"),
            ("[a]\nx: 1.2.3\n", "not a number"),
            ("[a]\nx: 1,5\n", "not a number"),
            ("[a]\nmeasured: yesterday\n", "not a number"),
            ("[A]\nx: 1\n", "not a section name"),
            ("[a]\nx 1\n", "not `key: value`"),
        ];
        for (text, expected) in refused {
            let error = parse_census_record(text).expect_err(text);
            assert!(error.contains(expected), "{text:?}: {error}");
        }
    }

    /// The checked-in record parses, and holds every section a census writes.
    #[test]
    fn the_checked_in_census_record_has_a_section_per_census() {
        let path = CENSUS_RECORD_PATH
            .split('/')
            .fold(workspace_root(), |acc, part| acc.join(part));
        let text =
            std::fs::read_to_string(&path).expect("remu64/tests/census.recorded is checked in");
        let record = parse_census_record(&text).expect("the checked-in record parses");
        for section in ["differential_census", "structure_census", "api_census"] {
            assert!(
                record.contains_key(&format!("{section}_measured")),
                "{CENSUS_RECORD_PATH} has no dated `[{}]` section",
                section.replace('_', "-")
            );
        }
    }

    /// The fix-it message names a line, and the line has to be one the parser
    /// takes. A message naming a method you cannot reach is a defect this
    /// project has shipped before.
    #[test]
    fn the_line_the_failure_tells_you_to_paste_is_a_line_the_parser_accepts() {
        let line = engine_digest_line(&workspace_root()).expect("digesting remu64/src");
        let text = format!("host: h\nmeasured: m\n{line}\n");
        let record = parse_perf_record(&text).expect("the pasted line must parse");
        assert_eq!(
            record.engine_digest,
            Some(engine_digest(&workspace_root()).expect("digesting remu64/src"))
        );
    }

    // ---- the bench stream -------------------------------------------

    fn stream(body: &str) -> String {
        format!("{BENCH_STREAM_VERSION}\nprotocol: warmup=1 passes=3 interleaved=1\n{body}")
    }

    #[test]
    fn a_stream_from_a_different_protocol_is_refused() {
        let err = parse_bench_stream("remu64-bench 2\nworkload: a samples=1.0\n")
            .expect_err("must be refused");
        assert!(err.contains(BENCH_STREAM_VERSION), "{err}");
    }

    /// The performance version of the mutation run that generated no mutants:
    /// a run with no workloads has no ratio outside its band, so every check
    /// below it passes vacuously.
    #[test]
    fn a_stream_with_no_workloads_is_refused() {
        let err = parse_bench_stream(&stream("")).expect_err("must be refused");
        assert!(err.contains("NOTHING"), "{err}");
    }

    #[test]
    fn a_workload_emitted_twice_is_refused() {
        let err = parse_bench_stream(&stream(
            "workload: a insns=1 samples=1.0\nworkload: a insns=1 samples=2.0\n",
        ))
        .expect_err("must be refused");
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn the_estimator_is_the_fastest_pass() {
        let m = Measured {
            name: "a".to_string(),
            samples: vec![12.0, 10.0, 40.0],
        };
        assert_eq!(m.best(), 10.0);
    }

    #[test]
    fn reproductions_counts_passes_within_five_percent_of_the_fastest() {
        let m = Measured {
            name: "a".to_string(),
            samples: vec![10.0, 10.4, 10.6, 20.0],
        };
        assert_eq!(m.reproductions(), 2);
    }

    /// Three of nine, two of three. Derived from the nine runs in the record's
    /// preamble rather than picked: the clean runs scored 4 to 8 and the
    /// polluted one scored 2.
    #[test]
    fn a_third_of_the_passes_must_reproduce_the_fastest_one() {
        assert_eq!(reproductions_required(9), 3);
        assert_eq!(reproductions_required(3), 2);
        assert_eq!(reproductions_required(1), 2);
    }

    #[test]
    fn a_run_whose_fastest_pass_stands_alone_is_refused() {
        let measured = vec![
            Measured {
                name: "hot_loop".to_string(),
                samples: vec![
                    100.0, 101.0, 102.0, 103.0, 104.0, 105.0, 106.0, 107.0, 108.0,
                ],
            },
            Measured {
                name: "decode".to_string(),
                samples: vec![10.0, 30.0, 31.0, 32.0, 33.0, 34.0, 35.0, 36.0, 37.0],
            },
        ];
        let busy = runs_taken_on_a_busy_machine(&measured);
        assert_eq!(busy.len(), 1, "{busy:?}");
        assert_eq!(busy[0].0, "decode");
        assert_eq!((busy[0].1, busy[0].2), (1, 3));
    }

    #[test]
    fn an_idle_run_is_believed() {
        let measured = vec![Measured {
            name: "hot_loop".to_string(),
            samples: vec![100.0, 101.0, 102.0, 190.0, 104.0],
        }];
        assert!(runs_taken_on_a_busy_machine(&measured).is_empty());
    }

    // ---- the ratio arithmetic ---------------------------------------

    fn one(name: &str, ns: f64) -> Measured {
        Measured {
            name: name.to_string(),
            samples: vec![ns],
        }
    }

    #[test]
    fn a_ratio_is_a_weighted_sum_over_one_workload() {
        let measured = vec![
            one("hot_loop", 100.0),
            one("decode", 20.0),
            one("fetch", 10.0),
            one("inst_bytes_buf", 30.0),
            one("exec_check", 5.0),
        ];
        let modelled = BENCH_RATIOS
            .iter()
            .find(|r| r.name == "modelled_share")
            .expect("modelled_share is in the list");
        // 20 + 10 + 30 + 2*5 = 70, over 100.
        assert!((compute_ratio(modelled, &measured).expect("computes") - 0.70).abs() < 1e-12);
    }

    /// A ratio that silently evaluated to nothing because its workload
    /// disappeared would be a gate that stopped gating without saying so.
    #[test]
    fn a_ratio_whose_workload_is_missing_says_which_one() {
        let measured = vec![one("hot_loop", 100.0)];
        let decode = BENCH_RATIOS
            .iter()
            .find(|r| r.name == "decode_share")
            .expect("decode_share is in the list");
        let err = compute_ratio(decode, &measured).expect_err("must fail");
        assert!(err.contains("decode"), "{err}");
    }

    /// A ratio that moved once and not again is a transient; a ratio that moved
    /// twice is a claim about the code. Both directions, because getting this
    /// backwards turns the gate into either a liar or a nuisance.
    #[test]
    fn only_a_ratio_that_moved_twice_is_a_failure() {
        let once = vec!["modelled_share".to_string()];
        let other = vec!["decode_share".to_string()];
        let both = vec!["decode_share".to_string(), "modelled_share".to_string()];

        assert!(
            moved_in_both(&once, &[]).is_empty(),
            "a ratio the confirmation found inside its band is not a failure"
        );
        assert!(
            moved_in_both(&once, &other).is_empty(),
            "two different ratios moving in two different runs confirms neither"
        );
        assert_eq!(
            moved_in_both(&once, &both),
            once,
            "a ratio outside in both runs is the failure, and only it"
        );
        assert_eq!(
            moved_in_both(&both, &both),
            both,
            "everything that moved twice is reported, not just the first"
        );
    }

    /// The confirmation must be the *same* measurement taken again. If it ever
    /// grew its own argument list, it would be a different experiment and the
    /// comparison between the two would mean nothing.
    #[test]
    fn the_confirmation_run_is_the_same_measurement() {
        let source = include_str!("main.rs");
        // The command itself, not this test's own mention of the call.
        let code = source
            .split_once(
                "
#[cfg(test)]",
            )
            .expect("the test module is below the code")
            .0;
        let calls = code
            .matches("take_one_measurement(&cargo, &cargo_args)")
            .count();
        assert_eq!(
            calls, 2,
            "`bench` takes the first measurement and the confirmation through the \
             same call with the same arguments; found {calls} such calls"
        );
    }

    /// The bench is run through `cargo bench`, which builds with the `bench`
    /// profile. Timing an unoptimised interpreter would measure a different
    /// program from the one that ships, and `[profile.dev.package.remu64]`
    /// makes that mistake quiet rather than obvious.
    #[test]
    fn the_bench_command_runs_the_ratios_target_through_cargo_bench() {
        assert_eq!(BENCH[0], "bench");
        assert!(BENCH.contains(&"--bench"));
        assert!(BENCH.contains(&"ratios"));
        assert_eq!(
            BENCH.last(),
            Some(&"--"),
            "arguments are forwarded to the harness, so the separator has to be last"
        );
    }

    /// The build has to be the same selection as the run, or it would warm a
    /// different target and the compile would land inside the measurement after
    /// all.
    #[test]
    fn the_build_step_selects_exactly_what_the_measured_step_runs() {
        assert_eq!(BENCH_BUILD.last(), Some(&"--no-run"));
        assert_eq!(
            &BENCH_BUILD[..BENCH_BUILD.len() - 1],
            &BENCH[..BENCH.len() - 1],
            "the build and the run must name the same package and bench target"
        );
    }

    // -----------------------------------------------------------------
    // Spaces baked into the middle of a message
    //
    // A `\` at the end of a line inside a string literal is a *string
    // continuation escape*: rustc drops the newline and the leading whitespace
    // of the next line, so a message can be indented in the source and still
    // read as one sentence. `rustfmt` is allowed to **rejoin** such a literal
    // when it decides the pieces fit differently, and when it does, the
    // indentation that used to be stripped becomes ordinary spaces inside the
    // string. What a reader then sees is
    //
    //     RAX counts the iterations that          actually ran
    //
    // and a message with a ten-space hole in the middle of a clause has already
    // started to mislead the person it was written for.
    //
    // The rule is checked against the *sources* rather than against a rendered
    // message, because the defect is invisible at a glance in both, and because
    // `cargo fmt` is what creates it: this has to hold *after* the formatter
    // has had its say, not before.

    /// How many spaces between two non-space characters make it the defect.
    ///
    /// Two spaces after a full stop is a typographic choice someone may have
    /// meant. Three or more in the middle of a clause is not a choice anyone
    /// makes on purpose in prose.
    const BAKED_RUN: usize = 3;

    /// Literals whose runs of spaces are a **value** rather than prose, each
    /// with the reason it is excused. Matched against the literal's own text,
    /// so an entry excuses one literal and reaches nothing else.
    ///
    /// Deliberately short, and it is meant to stay short: a list a reader
    /// checks is worth more than a list a reader trusts, and the moment this
    /// grows it stops being evidence and becomes a suppression file. The three
    /// structural cases — indentation that follows a newline *in the message*,
    /// a line of a laid-out block, and a label padded out to its `:` — are
    /// handled by rule in [`RunTracker::close`] instead, because a rule can be
    /// read once where a list has to be read every time.
    const BAKED_RUN_EXEMPT: &[(&str, &str)] = &[
        (
            "AMD64 Emulator",
            "the CPUID brand string: forty-eight exact bytes the emulator reports \
             about itself across leaves 0x80000002..=0x80000004, padded to the \
             width the architecture fixes. A value, not a message — shortening \
             the run changes what remu64 claims to be, and \
             machine_identity_hook_test.rs exists to notice when it moves",
        ),
        (
            "usage: cargo xtask <task>",
            "the task listing is a two-column table — task name, then what the \
             task does — and its rows are indented by one space, which is below \
             the width at which an indent is read as a block. The runs are what \
             put the second column where a reader can scan it",
        ),
    ];

    /// One baked run: where it is, how long, and enough of the text around it
    /// to recognise without opening the file.
    #[derive(Debug, PartialEq, Eq)]
    struct BakedRun {
        line: usize,
        column: usize,
        spaces: usize,
        excerpt: String,
    }

    /// Every baked run in one Rust source file.
    ///
    /// This **lexes** rather than searches, and the two things a scanner like
    /// this gets wrong are both about knowing what it is inside of.
    ///
    /// A plain per-line search for a run of spaces reported sixty-eight lines
    /// across this tree, because text like
    ///
    /// ```text
    /// "in"),        // in eax, dx
    /// ```
    ///
    /// puts a run between a closing quote and a comment, where it is not in the
    /// string at all. A scan that widens to whole literals but keeps no comment
    /// state does worse — 306 hits — because one `"` inside a `//` comment
    /// flips it into a literal it never leaves. So: comments (line, block and
    /// doc) are skipped, block comments nest, char literals are told apart from
    /// lifetimes, and a run is only ever reported from between a string
    /// literal's own quotes.
    ///
    /// Literals are tracked **across source lines**, which is the case a
    /// per-line scan cannot see: a multi-line literal's interior lines are
    /// fragments that begin with neither a quote nor a word, and a run sitting
    /// on one of them is exactly as baked as a run on a rejoined single line.
    ///
    /// Raw strings are lexed and their contents left alone. A raw string has no
    /// escapes, so it can carry no continuation for `rustfmt` to rejoin and the
    /// defect cannot be created in one; every run inside one was typed on
    /// purpose, and this tree uses them for fixtures whose spacing is the
    /// fixture.
    fn baked_runs_in(source: &str) -> Vec<BakedRun> {
        let chars: Vec<char> = source.chars().collect();
        let mut found = Vec::new();
        let mut index = 0usize;
        let mut line = 1usize;
        while index < chars.len() {
            let here = chars[index];
            if here == '\n' {
                line += 1;
                index += 1;
            } else if here == '/' && chars.get(index + 1) == Some(&'/') {
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
            } else if here == '/' && chars.get(index + 1) == Some(&'*') {
                index = skip_block_comment(&chars, index, &mut line);
            } else if here == '\'' {
                index = skip_quote_or_lifetime(&chars, index, &mut line);
            } else if starts_a_token(&chars, index) {
                match scan_string_literal(&chars, index, &mut line, &mut found) {
                    Some(after) => index = after,
                    None => index += 1,
                }
            } else {
                index += 1;
            }
        }
        found
    }

    /// Past a block comment, counting the lines it spans. They nest in Rust, so
    /// the depth is real and not decoration.
    fn skip_block_comment(chars: &[char], at: usize, line: &mut usize) -> usize {
        let mut index = at + 2;
        let mut depth = 1usize;
        while index < chars.len() && depth > 0 {
            if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
                depth += 1;
                index += 2;
            } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
                depth -= 1;
                index += 2;
            } else {
                if chars[index] == '\n' {
                    *line += 1;
                }
                index += 1;
            }
        }
        index
    }

    /// Past a char literal, or past the quote that opens a lifetime.
    ///
    /// A lifetime is a single quote that never closes, so mistaking one for a
    /// char literal would swallow the rest of the file up to the next quote —
    /// including every string literal in between.
    fn skip_quote_or_lifetime(chars: &[char], at: usize, line: &mut usize) -> usize {
        if chars.get(at + 1) == Some(&'\\') {
            let mut index = at + 2;
            while index < chars.len() && chars[index] != '\'' {
                if chars[index] == '\n' {
                    *line += 1;
                }
                index += 1;
            }
            index + 1
        } else if chars.get(at + 2) == Some(&'\'') {
            at + 3
        } else {
            at + 1
        }
    }

    /// Whether a token could begin here, rather than this being the middle of
    /// an identifier: the `b` and `r` in `abort` open no byte string.
    fn starts_a_token(chars: &[char], at: usize) -> bool {
        let could_open = matches!(chars[at], '"' | 'r' | 'b' | 'c');
        let boundary = at == 0 || !(chars[at - 1].is_alphanumeric() || chars[at - 1] == '_');
        could_open && boundary
    }

    /// Whether the escape beginning at `at` (the index of its `\`) denotes a
    /// space, and how many source characters it spans.
    ///
    /// `\x20` and `\u{20}` **are** spaces, and this tree writes one deliberately
    /// at the head of a continuation line so the leading space of an output line
    /// survives the continuation escape that would otherwise eat it. A scanner
    /// that read `\x20` as an ordinary character would call every one of those
    /// indented lines a hole in a sentence.
    fn escape_is_a_space(chars: &[char], at: usize) -> Option<usize> {
        let tail: String = chars[at..chars.len().min(at + 6)].iter().collect();
        if tail.starts_with("\\x20") {
            Some(4)
        } else if tail.starts_with("\\u{20}") {
            Some(6)
        } else {
            None
        }
    }

    /// The run of spaces currently open inside one string literal, and what
    /// stands on either side of it.
    struct RunTracker {
        /// How many spaces long, so far.
        run: usize,
        /// Where it started: source line, and index into the file's characters.
        run_line: usize,
        run_at: usize,
        /// Whether an ordinary character of the message precedes it. False at
        /// the start of the literal and after every newline the message itself
        /// carries.
        anchored: bool,
        /// The first non-space character of the message's current line, and how
        /// many spaces stood in front of it.
        line_head: Option<char>,
        leading_spaces: usize,
        /// The last non-space character before the run.
        previous: Option<char>,
        /// Whether a space has already been seen on this line, and — recorded
        /// when the `:` itself was read — whether the most recent `:` closed the
        /// line's very first word. `run:` does; `"it failed":` does not.
        space_seen: bool,
        colon_closed_first_word: bool,
        /// What has been found so far, before the exemption list is consulted.
        runs: Vec<BakedRun>,
    }

    impl RunTracker {
        fn new(at: usize, line: usize) -> Self {
            RunTracker {
                run: 0,
                run_line: line,
                run_at: at,
                anchored: false,
                line_head: None,
                leading_spaces: 0,
                previous: None,
                space_seen: false,
                colon_closed_first_word: false,
                runs: Vec::new(),
            }
        }

        /// One space of the message, however it was spelled in the source.
        fn space(&mut self, at: usize, line: usize) {
            if self.run == 0 {
                self.run_at = at;
                self.run_line = line;
            }
            self.run += 1;
            self.space_seen = true;
            if self.line_head.is_none() {
                self.leading_spaces += 1;
            }
        }

        /// A newline the *message* carries. What follows it is that line's
        /// indentation, and deliberate.
        fn newline(&mut self) {
            self.run = 0;
            self.anchored = false;
            self.line_head = None;
            self.leading_spaces = 0;
            self.previous = None;
            self.space_seen = false;
            self.colon_closed_first_word = false;
        }

        /// A continuation escape: rustc removes the newline and the whitespace
        /// after it, so nothing there reaches the message and the characters on
        /// either side of it end up adjacent.
        fn continuation(&mut self) {
            self.run = 0;
        }

        /// One ordinary character of the message, which is what closes a run.
        fn ordinary(&mut self, chars: &[char], ch: char) {
            self.close(chars, Some(ch));
            self.anchored = true;
            self.run = 0;
            if ch == ':' {
                self.colon_closed_first_word = !self.space_seen;
            }
            self.line_head.get_or_insert(ch);
            self.previous = Some(ch);
        }

        /// Record the run that `next` just ended — or, when `next` is `None`,
        /// the run that ran into the literal's closing quote — unless it is
        /// layout rather than a hole in a sentence.
        fn close(&mut self, chars: &[char], next: Option<char>) {
            if self.run < BAKED_RUN || !self.anchored {
                // Nothing of the message precedes it: this is the indentation
                // of a continuation line, which is how a laid-out message is
                // written.
                return;
            }
            // A label padded out to a column before its separator. Nobody
            // writes `word   : value` in a sentence, and every report this tree
            // prints is built out of exactly that shape.
            if next == Some(':') {
                return;
            }
            // The gap *after* such a separator — but only where the `:` closed
            // the line's first word, which is what makes it a label. A `:` deep
            // inside a sentence closes a clause, and the hole after it is a
            // hole: `... flattened to "it failed":          {error}` is the
            // defect, `run:      {}` is a column.
            if self.previous == Some(':') && self.colon_closed_first_word {
                return;
            }
            // A line of a laid-out block rather than a line of prose: a line
            // indented as a block, or the `#` comment header of a generated
            // file. Those blocks are column tables whose spacing is their
            // content — `remu64/tests/isa_surface.expected` is compared byte for
            // byte — and no sentence in this tree opens with a `#` or with an
            // indent this deep. One or two leading spaces is a list bullet, not
            // a block, and stays in scope.
            if self.line_head == Some('#') || self.leading_spaces >= BAKED_RUN {
                return;
            }
            self.runs.push(BakedRun {
                line: self.run_line,
                column: column_of(chars, self.run_at),
                spaces: self.run,
                excerpt: excerpt(chars, self.run_at, self.run),
            });
        }
    }

    /// Scan one string literal starting at `at` (which may carry a `b`, `c`
    /// and/or `r` prefix), push any baked run it holds, and answer the index
    /// just past its closing quote. `None` if no literal starts here after all.
    fn scan_string_literal(
        chars: &[char],
        at: usize,
        line: &mut usize,
        found: &mut Vec<BakedRun>,
    ) -> Option<usize> {
        let mut index = at;
        if matches!(chars.get(index), Some('b') | Some('c')) {
            index += 1;
        }
        let raw = chars.get(index) == Some(&'r');
        if raw {
            index += 1;
        }
        let mut hashes = 0usize;
        while raw && chars.get(index) == Some(&'#') {
            hashes += 1;
            index += 1;
        }
        if chars.get(index) != Some(&'"') {
            return None;
        }
        index += 1;
        if raw {
            return Some(skip_raw_string(chars, index, hashes, line));
        }

        let mut content = String::new();
        let mut tracker = RunTracker::new(index, *line);
        let end = loop {
            if index >= chars.len() {
                break chars.len();
            }
            let here = chars[index];
            if here == '"' {
                // A run that ran into the closing quote is padding out to a
                // fixed width — which is a *value*, and a value is what
                // BAKED_RUN_EXEMPT is for.
                tracker.close(chars, None);
                break index + 1;
            }
            if here == '\\' {
                if let Some(width) = escape_is_a_space(chars, index) {
                    tracker.space(index, *line);
                    content.push(' ');
                    index += width;
                    continue;
                }
                match chars.get(index + 1) {
                    None => break chars.len(),
                    Some('\n') | Some('\r') => {
                        index += 1;
                        while index < chars.len() && chars[index].is_whitespace() {
                            if chars[index] == '\n' {
                                *line += 1;
                            }
                            index += 1;
                        }
                        tracker.continuation();
                    }
                    Some('n') | Some('r') => {
                        tracker.newline();
                        content.push('\n');
                        index += 2;
                    }
                    // Every other escape is one ordinary character.
                    Some(other) => {
                        tracker.ordinary(chars, *other);
                        content.push(*other);
                        index += 2;
                    }
                }
                continue;
            }
            if here == '\n' || here == '\r' {
                if here == '\n' {
                    *line += 1;
                    content.push('\n');
                }
                tracker.newline();
                index += 1;
                continue;
            }
            if here == ' ' {
                tracker.space(index, *line);
                content.push(' ');
                index += 1;
                continue;
            }
            tracker.ordinary(chars, here);
            content.push(here);
            index += 1;
        };

        if !BAKED_RUN_EXEMPT
            .iter()
            .any(|(needle, _)| content.contains(needle))
        {
            found.append(&mut tracker.runs);
        }
        Some(end)
    }

    /// Past a raw string's closing quote and hashes, counting the lines it
    /// spans.
    fn skip_raw_string(chars: &[char], from: usize, hashes: usize, line: &mut usize) -> usize {
        let mut index = from;
        while index < chars.len() {
            if chars[index] == '\n' {
                *line += 1;
            }
            if chars[index] == '"'
                && (0..hashes).all(|offset| chars.get(index + 1 + offset) == Some(&'#'))
            {
                return index + 1 + hashes;
            }
            index += 1;
        }
        index
    }

    /// The 1-based column `at` sits at on its source line.
    fn column_of(chars: &[char], at: usize) -> usize {
        let start = chars[..at]
            .iter()
            .rposition(|c| *c == '\n')
            .map_or(0, |p| p + 1);
        at - start + 1
    }

    /// The text on either side of a run, clipped to its own source line, so a
    /// failure shows the hole rather than only a coordinate.
    fn excerpt(chars: &[char], at: usize, run: usize) -> String {
        const AROUND: usize = 42;
        let line_start = chars[..at]
            .iter()
            .rposition(|c| *c == '\n')
            .map_or(0, |p| p + 1);
        let line_end = chars[at..]
            .iter()
            .position(|c| *c == '\n')
            .map_or(chars.len(), |p| at + p);
        let from = at.saturating_sub(AROUND).max(line_start);
        let to = (at + run + AROUND).min(line_end);
        let mut text = String::new();
        if from > line_start {
            text.push('…');
        }
        text.extend(chars[from..to].iter());
        if to < line_end {
            text.push('…');
        }
        text
    }

    /// Every `.rs` file under the roots [`tree_digest`] digests.
    fn rust_sources_under_digested_roots(workspace: &Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for root in DIGESTED_ROOTS {
            collect_inputs(&workspace.join(root), &mut paths).expect("walking a crate directory");
        }
        paths.retain(|path| path.extension().and_then(|e| e.to_str()) == Some("rs"));
        paths.sort();
        paths
    }

    /// No message in this workspace carries a run of spaces `rustfmt` baked
    /// into the middle of it.
    #[test]
    fn no_string_literal_carries_indentation_baked_into_the_middle_of_it() {
        let workspace = workspace_root();
        let sources = rust_sources_under_digested_roots(&workspace);
        assert!(
            sources.len() > 100,
            "the walk found only {} .rs files under {DIGESTED_ROOTS:?}; a scan that found nothing to scan proves nothing",
            sources.len()
        );

        let mut offences = Vec::new();
        for path in &sources {
            let text = std::fs::read_to_string(path).expect("reading a source file");
            let rel = workspace_relative(&workspace, path);
            for run in baked_runs_in(&text) {
                offences.push(format!(
                    "{rel}:{}:{}: {} spaces in `{}`",
                    run.line, run.column, run.spaces, run.excerpt
                ));
            }
        }

        assert!(
            offences.is_empty(),
            "{} string-literal run(s) of {BAKED_RUN}+ spaces sit in the middle of a message. A backslash continuation strips the source indentation; rustfmt rejoining the literal turns that indentation into spaces the reader sees. Rewrite the message so it reads as one sentence — a single long source line is fine, rustfmt leaves long literals alone — or, if the run is a value rather than prose, add the literal to BAKED_RUN_EXEMPT with the reason:\n{}",
            offences.len(),
            offences.join("\n")
        );
    }

    /// The combinators whose argument is evaluated whether or not it is used.
    /// `ok_or_else`, `unwrap_or_else`, `or_else`, `map_or_else` and `then`
    /// take a closure instead.
    const EAGER_COMBINATORS: &[&str] =
        &[".ok_or(", ".unwrap_or(", ".or(", ".map_or(", ".then_some("];

    /// Where `source` hands an eager combinator an `EmulatorError` it builds on
    /// the spot, as `(line, excerpt)`. Whitespace between the parenthesis and
    /// the error is skipped, because rustfmt breaks exactly these calls across
    /// lines; a match that sits after `//` on its own line is prose, not code.
    fn eager_errors_in(source: &str) -> Vec<(usize, String)> {
        let mut found = Vec::new();
        for combinator in EAGER_COMBINATORS {
            for (at, _) in source.match_indices(combinator) {
                let line_start = source[..at].rfind('\n').map_or(0, |p| p + 1);
                if source[line_start..at].contains("//") {
                    continue;
                }
                let mut rest = source[at + combinator.len()..].trim_start();
                if let Some(inner) = rest.strip_prefix("Err(") {
                    rest = inner.trim_start();
                }
                while let Some(inner) = ["crate::", "remu64::", "error::"]
                    .iter()
                    .find_map(|prefix| rest.strip_prefix(prefix))
                {
                    rest = inner;
                }
                if rest.starts_with("EmulatorError::") {
                    let line = source[..at].matches('\n').count() + 1;
                    let line_end = source[at..].find('\n').map_or(source.len(), |p| at + p);
                    found.push((line, source[line_start..line_end].trim().to_string()));
                }
            }
        }
        found.sort();
        found
    }

    /// **No memory backing or engine path builds an `EmulatorError` on its
    /// success path** (task PERFREG).
    ///
    /// `OwnedMemory::permissions` and `MemoryTrait::read` answered a hit with
    /// `find_region(..).ok_or(EmulatorError::UnmappedMemory { .. })?`, which
    /// builds the error on every call and drops it on every hit. That cost
    /// nothing while `EmulatorError`'s drop glue was a leaf LLVM inlined and
    /// folded away for a variant it could see. `6064b55` (ERRSIZE) boxed two
    /// payloads that own a `String`, the glue grew a stack frame and a
    /// non-tail call, and it stopped being inlined: 5 out-of-line call sites
    /// at `6eb1857`, 237 at `6064b55`, in a `codegen-units=1` build of the
    /// `ratios` bench. Three of them ran per instruction — the executability
    /// check twice, through a `check_executable` that the call pushed over the
    /// inlining threshold, and the fetch once. `hot_loop` went from 39.0 to
    /// 48.6 ns at `6064b55` (the controller's bisect, cg1), and main
    /// (`d06115e`) retired 12% more instructions than `6eb1857` at cg1 (PMC).
    /// The story and the figures are in `remu64/benches/perf.recorded`'s
    /// PERFREG note.
    ///
    /// The fix does not depend on the glue's size, which is why it is the fix:
    /// an error built only on the miss is never dropped on the hit. Clippy
    /// will not keep it that way — `unnecessary_lazy_evaluations` calls
    /// `ok_or_else(|| EmulatorError::Variant { .. })` needless and asks for
    /// the eager form back, which is why four of the sites are `let .. else`
    /// — so this check does, and its message names that way out.
    ///
    /// It is a text scan for a literal `EmulatorError::` (optionally behind
    /// `Err(` and `crate::`/`remu64::`/`error::`), so it does **not** see: an
    /// eager call to a helper that returns one (`.ok_or(unmapped(a))`, which
    /// also runs on every hit — a helper, `#[cold]` or not, belongs inside the
    /// closure or the `else`, where this check has no opinion on it); an alias
    /// (`Self::Error::`, `E::`); an error built into a local and dropped on
    /// the hit; or a line on which `//` appears earlier inside a string
    /// literal. It sees every one of the twelve sites that existed. The scope
    /// is every crate's `src/` on purpose, cold paths included: which paths
    /// are hot is not visible to a text scan, and building the error only on
    /// the failure is never wrong. Tests and benches are not scanned.
    #[test]
    fn no_engine_or_memory_path_builds_an_error_it_may_drop_on_success() {
        let workspace = workspace_root();
        let sources: Vec<PathBuf> = rust_sources_under_digested_roots(&workspace)
            .into_iter()
            .filter(|path| {
                let rel = workspace_relative(&workspace, path);
                rel.split('/').nth(1) == Some("src") && !rel.starts_with("xtask/")
            })
            .collect();
        assert!(
            sources.len() > 50,
            "the walk found only {} .rs files under the crates' src/ directories; a scan that found nothing to scan proves nothing",
            sources.len()
        );

        let mut offences = Vec::new();
        for path in &sources {
            let text = std::fs::read_to_string(path).expect("reading a source file");
            let rel = workspace_relative(&workspace, path);
            for (line, excerpt) in eager_errors_in(&text) {
                offences.push(format!("{rel}:{line}: {excerpt}"));
            }
        }

        assert!(
            offences.is_empty(),
            "{} call(s) build an EmulatorError as the argument of an eager combinator, so the error is constructed on every call and dropped on every success. Since 6064b55 that drop is an out-of-line call, and on a per-instruction path it cost hot_loop about 20% (task PERFREG, remu64/benches/perf.recorded). Build the error only on the failure. `let Some(x) = .. else {{ return Err(EmulatorError::..) }};` works everywhere. The closure form (ok_or_else, unwrap_or_else, or_else, map_or_else, then) works only when a field is computed: when every field is a plain value, clippy's unnecessary_lazy_evaluations, a gate step under -D warnings, calls the closure needless and asks for the eager form back:\n{}",
            offences.len(),
            offences.join("\n")
        );
    }

    /// The eager shape is found across the line break rustfmt puts in it, and
    /// behind `Err(` and a path prefix.
    #[test]
    fn an_eager_error_is_found_in_the_shapes_rustfmt_writes() {
        let err = ["Emulator", "Error::UnmappedMemory {"].concat();
        let source = format!(
            "let r = self\n    .find_region(a)\n    .ok_or({err}\n        address: a,\n    }})?;\nlet p = q.unwrap_or(Err(crate::{err} }}));\nlet c = d.then_some({err} }});\n"
        );
        let found = eager_errors_in(&source);
        assert_eq!(
            found.iter().map(|(line, _)| *line).collect::<Vec<_>>(),
            vec![3, 6, 7],
            "{found:?}"
        );
    }

    /// The lazy forms, a different error type and a comment are not offences.
    #[test]
    fn a_lazy_error_a_comment_and_another_type_are_not_eager_errors() {
        let err = ["Emulator", "Error::UnmappedMemory {"].concat();
        let source = format!(
            "let r = x.ok_or_else(|| {err} }})?;\nlet s = y.ok_or(Other::Missing)?;\n// was `.ok_or({err} }})`\nlet t = z.or_else(|_| Err({err} }}));\n"
        );
        assert_eq!(eager_errors_in(&source), Vec::new());
    }

    /// The fixtures below are built at run time rather than written out, so
    /// that a scanner reading *this* file does not find its own examples.
    fn spaces(n: usize) -> String {
        " ".repeat(n)
    }

    /// A hole in the middle of a sentence is the whole point.
    #[test]
    fn a_run_between_two_words_of_a_message_is_found() {
        let source = format!(
            "assert!(ok, \"RAX counts the iterations that{}actually ran\");",
            spaces(10)
        );
        let found = baked_runs_in(&source);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].line, 1);
        assert_eq!(found[0].spaces, 10);
    }

    /// The first thing this gets wrong: a run that is not in the string.
    #[test]
    fn a_run_after_the_closing_quote_is_not_in_the_string() {
        let source = format!("(0xed, \"in\"),{}// in eax, dx", spaces(8));
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    /// The second thing it gets wrong: a `"` inside a comment that is never
    /// closed, which flips a comment-blind scan into a literal it never leaves.
    #[test]
    fn a_quote_inside_a_comment_does_not_open_a_literal() {
        let source = format!(
            "// the register is spelled \"r/m\", not r-slash-m\nlet gap = 1;{}// {}x\n",
            spaces(4),
            spaces(4)
        );
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    /// What the continuation escape is *for*: indentation the compiler removes
    /// is not in the message, however much of it there is.
    #[test]
    fn indentation_a_continuation_escape_strips_is_not_in_the_message() {
        let source = "assert!(ok, \"one sentence \\\n             split over two lines\");";
        assert_eq!(baked_runs_in(source), Vec::new());
    }

    /// A literal is tracked across source lines: a run on an interior line of a
    /// multi-line literal is exactly as baked as one on a rejoined single line,
    /// and a per-line scan cannot see it.
    #[test]
    fn a_run_on_an_interior_line_of_a_multi_line_literal_is_found() {
        let source = format!(
            "assert!(\n    ok,\n    \"\n{{}} case(s) never produced both answers of a flag rule{}they compare:\n{{}}\n\",\n);",
            spaces(14)
        );
        let found = baked_runs_in(&source);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].spaces, 14);
        assert_eq!(found[0].line, 4, "the interior line, not the opening one");
    }

    /// Indentation after a newline the message itself carries is how a
    /// multi-line message is laid out.
    #[test]
    fn indentation_after_a_newline_in_the_message_is_layout() {
        let source = format!("println!(\"first\\n{}second\");", spaces(6));
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    /// A label padded out to its `:`, which is what every report in this tree
    /// is built from.
    #[test]
    fn a_label_padded_out_to_its_separator_is_a_column() {
        let before = format!("println!(\"binaries{}: {{}}\", n);", spaces(23));
        assert_eq!(baked_runs_in(&before), Vec::new());
        let after = format!("eprintln!(\"run:{}{{}}\", counts);", spaces(6));
        assert_eq!(baked_runs_in(&after), Vec::new());
    }

    /// A `:` deep inside a sentence closes a clause, not a label, and the hole
    /// after it is still a hole.
    #[test]
    fn a_colon_in_the_middle_of_a_sentence_does_not_make_a_column() {
        let source = format!(
            "assert!(ok, \"rather than being flattened to it failed:{}{{error}}\");",
            spaces(18)
        );
        let found = baked_runs_in(&source);
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// A `#` comment header of a generated file, or a line indented as a block,
    /// is a column table rather than prose.
    #[test]
    fn a_line_of_a_laid_out_block_is_not_a_sentence() {
        let hashed = format!(
            "const HEADER: &str = \"\\\n#     Executes{}-- a handler ran.\n\";",
            spaces(11)
        );
        assert_eq!(baked_runs_in(&hashed), Vec::new());
        let indented = format!("println!(\"{}decoy:{}the control\");", spaces(9), spaces(4));
        assert_eq!(baked_runs_in(&indented), Vec::new());
    }

    /// One or two leading spaces is a bullet on a list item, not a block, and a
    /// hole later in that line is a hole. `final_forms.rs` had exactly this.
    #[test]
    fn a_two_space_bullet_does_not_excuse_the_rest_of_the_line() {
        let source = format!(
            "wrong.push(format!(\"  {{}}: claims {{:?}}, which appears twice{}so which one is meant is undecided\", name, code));",
            spaces(18)
        );
        let found = baked_runs_in(&source);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].spaces, 18);
    }

    /// `\x20` is a space, not a character: the tree writes one at the head of a
    /// continuation line so the output line keeps its leading space. Read as an
    /// ordinary character it would make the line's indent zero, and every
    /// indented line of every report a hole in a sentence.
    #[test]
    fn an_escaped_space_counts_as_a_space() {
        let source = format!(
            "println!(\"the byte scan is a superset\\n\\\n         \\x20{}also reached, so this is a floor\\n\");",
            spaces(9)
        );
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    /// The second exemption, checked the same way as the first.
    #[test]
    fn the_usage_table_is_excused_and_nothing_else_is() {
        let table = format!(
            "eprintln!(\"usage: cargo xtask <task> [args...]\\n\\\n         \\x20 gate{}fmt --check\\n\");",
            spaces(6)
        );
        assert_eq!(baked_runs_in(&table), Vec::new());
        let prose = format!(
            "eprintln!(\"how the tasks work\\n\\\n         \\x20 gate{}fmt --check\\n\");",
            spaces(6)
        );
        assert_eq!(
            baked_runs_in(&prose).len(),
            1,
            "one leading space is a row of a table only because the list says \
             this literal is one"
        );
    }

    /// The exemption list is load-bearing, and this is what it bears: the same
    /// literal with any other text in it is reported.
    #[test]
    fn the_brand_string_is_excused_and_nothing_else_is() {
        let brand = format!("let b = \"AMD64 Emulator  in Pure Rust{}\";", spaces(20));
        assert_eq!(
            baked_runs_in(&brand),
            Vec::new(),
            "the CPUID brand string is a value and BAKED_RUN_EXEMPT says so"
        );
        let other = format!(
            "let b = \"Some Other Machine In Some Language{}\";",
            spaces(20)
        );
        let found = baked_runs_in(&other);
        assert_eq!(
            found.len(),
            1,
            "without the exemption the same shape is reported, so the entry is \
             excusing something real rather than decorating the list: {found:?}"
        );
    }

    /// A raw string carries no escapes, so no continuation and no defect: its
    /// spacing is whatever was typed, which is the point of writing one.
    #[test]
    fn a_raw_string_is_left_alone() {
        let source = format!("let fixture = r\"col{}col\";", spaces(6));
        assert_eq!(baked_runs_in(&source), Vec::new());
    }

    // --- No reservation from a count the file declares (task R9 slice T2
    // fix round 2, the owner's structural guard) -----------------------------

    /// The calls that reserve memory ahead of the entries that fill it.
    const RESERVING_CALLS: [&str; 3] = ["with_capacity(", ".reserve(", ".reserve_exact("];

    /// One reservation site: its line, the call, and its size argument with
    /// whitespace collapsed.
    #[derive(Debug, PartialEq, Eq)]
    struct Reservation {
        line: usize,
        call: &'static str,
        size: String,
    }

    /// The text from `open_at` (just past an opening bracket) to its
    /// matching `close`, or `None` when the text ends first.
    fn bracketed(source: &str, open_at: usize, open: char, close: char) -> Option<&str> {
        let mut depth = 1usize;
        for (at, c) in source[open_at..].char_indices() {
            if c == open {
                depth += 1;
            } else if c == close {
                depth -= 1;
                if depth == 0 {
                    return Some(&source[open_at..open_at + at]);
                }
            }
        }
        None
    }

    /// A size argument as the scan compares it: whitespace collapsed, and
    /// the trailing comma of rustfmt's one-argument-per-line form dropped.
    fn collapsed(size: &str) -> String {
        let size = size.split_whitespace().collect::<Vec<_>>().join(" ");
        size.trim_end_matches(',').trim().to_string()
    }

    /// `source` with every comment and the contents of every string and
    /// character literal replaced by spaces, newlines kept, so every byte
    /// offset and line number is the source's. A brace or a call spelled
    /// inside a literal or a comment is then neither code nor a site.
    fn masked(source: &str) -> String {
        let chars: Vec<char> = source.chars().collect();
        let mut out: Vec<char> = chars.clone();
        let blank = |out: &mut Vec<char>, from: usize, to: usize| {
            for c in &mut out[from..to] {
                if *c != '\n' {
                    *c = ' ';
                }
            }
        };
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            if c == '/' && next == Some('/') {
                let end = (i..chars.len())
                    .find(|&j| chars[j] == '\n')
                    .unwrap_or(chars.len());
                blank(&mut out, i, end);
                i = end;
            } else if c == '/' && next == Some('*') {
                let (mut depth, mut j) = (1usize, i + 2);
                while j < chars.len() && depth > 0 {
                    if chars[j] == '/' && chars.get(j + 1) == Some(&'*') {
                        depth += 1;
                        j += 2;
                    } else if chars[j] == '*' && chars.get(j + 1) == Some(&'/') {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                blank(&mut out, i, j);
                i = j;
            } else if c == 'r'
                && (i == 0 || !ident(chars[i - 1]) || chars[i - 1] == 'b')
                && matches!(next, Some('"') | Some('#'))
                && {
                    let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
                    chars.get(i + 1 + hashes) == Some(&'"')
                }
            {
                let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
                let open = i + 1 + hashes;
                let mut j = open + 1;
                let end = loop {
                    if j >= chars.len() {
                        break chars.len();
                    }
                    if chars[j] == '"'
                        && chars[j + 1..]
                            .iter()
                            .take(hashes)
                            .filter(|&&h| h == '#')
                            .count()
                            == hashes
                    {
                        break j;
                    }
                    j += 1;
                };
                blank(&mut out, open + 1, end);
                i = (end + 1 + hashes).min(chars.len());
            } else if c == '"' {
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '"' {
                    j += if chars[j] == '\\' { 2 } else { 1 };
                }
                let end = j.min(chars.len());
                blank(&mut out, i + 1, end);
                i = end + 1;
            } else if c == '\'' {
                // A character literal (`'x'`, `'\n'`, `'\u{..}'`), not a
                // lifetime (`'a`).
                let close = if next == Some('\\') {
                    (i + 2..(i + 12).min(chars.len())).find(|&j| chars[j] == '\'')
                } else if chars.get(i + 2) == Some(&'\'') {
                    Some(i + 2)
                } else {
                    None
                };
                match close {
                    Some(end) => {
                        blank(&mut out, i + 1, end);
                        i = end + 1;
                    }
                    None => i += 1,
                }
            } else {
                i += 1;
            }
        }
        out.into_iter().collect()
    }

    /// The code of `source` the scan reads: [`masked`], with the span of
    /// every `#[cfg(test)]` module blanked — `mod name { .. }` to its
    /// closing brace, or `mod name;` — and nothing else. A test module in
    /// the middle of a file hides only itself (review I1), and a
    /// `#[cfg(test)]` on a function or a statement hides nothing: that code
    /// is compiled into the tests only, but its reservations are reviewed
    /// like any other rather than assumed harmless. Also the names of the
    /// `mod name;` modules, whose files hold tests only.
    fn production_code(source: &str) -> (String, Vec<String>) {
        let mut code: Vec<char> = masked(source).chars().collect();
        let text: String = code.iter().collect();
        let mut external = Vec::new();
        let mut spans = Vec::new();
        for (at, _) in text.match_indices("#[cfg(test)]") {
            let start = text[..at].chars().count();
            let mut j = start + "#[cfg(test)]".len();
            let mut pathed = false;
            // Further attributes and whitespace, then an optional
            // visibility, then `mod`.
            loop {
                while j < code.len() && code[j].is_whitespace() {
                    j += 1;
                }
                if code.get(j) == Some(&'#') && code.get(j + 1) == Some(&'[') {
                    pathed |= code[j..].iter().take(7).collect::<String>() == "#[path ";
                    let mut depth = 0i32;
                    while j < code.len() {
                        match code[j] {
                            '[' => depth += 1,
                            ']' => {
                                depth -= 1;
                                if depth == 0 {
                                    j += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    continue;
                }
                break;
            }
            let rest: String = code[j..(j + 64).min(code.len())].iter().collect();
            let rest = rest
                .strip_prefix("pub(crate) ")
                .or_else(|| rest.strip_prefix("pub(super) "))
                .or_else(|| rest.strip_prefix("pub "))
                .unwrap_or(&rest);
            let Some(after_mod) = rest.strip_prefix("mod ") else {
                continue;
            };
            let name: String = after_mod
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let Some(stop) = (j..code.len()).find(|&k| code[k] == '{' || code[k] == ';') else {
                continue;
            };
            if code[stop] == ';' {
                // A `#[path]` module is a file outside this tree (a shared
                // test fixture), not one to leave out of it.
                if !pathed {
                    external.push(name);
                }
                spans.push((start, stop + 1));
                continue;
            }
            let mut depth = 0i32;
            let mut end = code.len();
            for (k, &c) in code.iter().enumerate().skip(stop) {
                if c == '{' {
                    depth += 1;
                } else if c == '}' {
                    depth -= 1;
                    if depth == 0 {
                        end = k + 1;
                        break;
                    }
                }
            }
            spans.push((start, end));
        }
        for (from, to) in spans {
            for c in &mut code[from..to] {
                if *c != '\n' {
                    *c = ' ';
                }
            }
        }
        (code.into_iter().collect(), external)
    }

    /// Every reservation in the production code of `source`
    /// ([`production_code`]): `with_capacity(n)`, `.reserve(n)`,
    /// `.reserve_exact(n)`, `.resize(n, _)`, `.resize_with(n, _)`,
    /// `vec![x; n]`, `repeat(x).take(n)` and `repeat_n(x, n)`, each with its
    /// size argument.
    fn reservations_in(source: &str) -> Vec<Reservation> {
        let code = production_code(source).0;
        let line_of = |at: usize| code[..at].matches('\n').count() + 1;
        let mut found = Vec::new();
        // The first argument of a call whose arguments are `inner`.
        let first_argument = |inner: &str| -> String {
            let mut depth = 0i32;
            for (i, c) in inner.char_indices() {
                match c {
                    '(' | '[' | '{' | '<' => depth += 1,
                    ')' | ']' | '}' | '>' => depth -= 1,
                    ',' if depth == 0 => return collapsed(&inner[..i]),
                    _ => {}
                }
            }
            collapsed(inner)
        };
        for call in [".resize(", ".resize_with("] {
            for (at, _) in code.match_indices(call) {
                if let Some(inner) = bracketed(&code, at + call.len(), '(', ')') {
                    found.push(Reservation {
                        line: line_of(at),
                        call,
                        size: first_argument(inner),
                    });
                }
            }
        }
        for (at, _) in code.match_indices("repeat(") {
            if at > 0 && code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let open = at + "repeat(".len();
            let Some(inner) = bracketed(&code, open, '(', ')') else {
                continue;
            };
            let after = &code[open + inner.len() + 1..];
            let trimmed = after.trim_start();
            if let Some(take) = trimmed.strip_prefix(".take(") {
                let take_at = code.len() - take.len();
                if let Some(size) = bracketed(&code, take_at, '(', ')') {
                    found.push(Reservation {
                        line: line_of(at),
                        call: "repeat(_).take(",
                        size: collapsed(size),
                    });
                }
            }
        }
        for (at, _) in code.match_indices("repeat_n(") {
            if let Some(inner) = bracketed(&code, at + "repeat_n(".len(), '(', ')') {
                let mut depth = 0i32;
                let comma = inner.char_indices().find(|&(_, c)| {
                    match c {
                        '(' | '[' | '{' => depth += 1,
                        ')' | ']' | '}' => depth -= 1,
                        _ => {}
                    }
                    c == ',' && depth == 0
                });
                if let Some((i, _)) = comma {
                    found.push(Reservation {
                        line: line_of(at),
                        call: "repeat_n(_, ",
                        size: collapsed(&inner[i + 1..]),
                    });
                }
            }
        }
        for call in RESERVING_CALLS {
            for (at, _) in code.match_indices(call) {
                if let Some(size) = bracketed(&code, at + call.len(), '(', ')') {
                    found.push(Reservation {
                        line: line_of(at),
                        call,
                        size: collapsed(size),
                    });
                }
            }
        }
        for (at, _) in code.match_indices("vec![") {
            let Some(inner) = bracketed(&code, at + "vec![".len(), '[', ']') else {
                continue;
            };
            // `vec![x; n]`: the count is after the top-level `;`.
            let mut depth = 0i32;
            let mut semicolon = None;
            for (i, c) in inner.char_indices() {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ';' if depth == 0 => semicolon = Some(i),
                    _ => {}
                }
            }
            if let Some(i) = semicolon {
                found.push(Reservation {
                    line: line_of(at),
                    call: "vec![_; ",
                    size: collapsed(&inner[i + 1..]),
                });
            }
        }
        found.sort_by_key(|r| r.line);
        found
    }

    /// A size known when the code is compiled: an integer literal (with an
    /// optional type suffix) or an upper-case constant, optionally `as` a
    /// type.
    fn is_compile_time_size(size: &str) -> bool {
        let size = size.split(" as ").next().unwrap_or(size).trim();
        let literal = size.starts_with(|c: char| c.is_ascii_digit())
            && size.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        let constant = size.chars().any(|c| c.is_ascii_uppercase())
            && size
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        literal || constant
    }

    /// The reviewed reservations of `rdex/src/` whose size is not a
    /// compile-time constant: `(path under rdex/src/, size, how many sites,
    /// why it is bounded by bytes already present)`. An entry applies only in
    /// its own file, and only to the number of sites that were reviewed: a
    /// new site that reuses a reviewed spelling (a declared count renamed
    /// `rows`, say) changes the count and fails, and needs its own review.
    /// An entry whose count no longer matches — fewer sites, or none — fails
    /// too, so the list cannot outlive the code it excuses (R9-T2's approving
    /// review, G1).
    ///
    /// R9-T2 wrote it for `clr_metadata/` alone; task FUZZ extended the scan
    /// to every reader of rdex (the controller's addendum: "the end state is
    /// the guard covering all of rdex's hostile-input readers"). That review
    /// found four sites a hostile input drove — the Guard CF list in
    /// `pointer_tables/scan.rs`, the `pe_cxx_eh` lists, the API-set map and
    /// the IAT read — and fixed them (`tests/declared_count_reservations.rs`,
    /// `tests/fuzz_regressions/pointer_tables/`). Three entries below are
    /// bounded by a ceiling and not by bytes present, and say so: the image
    /// buffers sized by `SizeOfImage` (`MAX_IMAGE_SIZE`), a follow-up.
    const RDEX_RESERVATIONS_REVIEWED: &[(&str, &str, usize, &str)] = &[
        // --- clr_metadata/ (task R9 slice T2) ---
        (
            "clr_metadata/interop.rs",
            "rows as usize",
            8,
            "a table's rows, which open_root held to the table stream's bytes (every row is at least two bytes present), to MAX_CLR_TABLE_ROWS and to the rows budget",
        ),
        (
            "clr_metadata/interop.rs",
            "self.tables.rows(t::MODULE_REF) as usize",
            1,
            "the ModuleRef rows, held by open_root as every table's are",
        ),
        (
            "clr_metadata/interop.rs",
            "all.len()",
            1,
            "the keys already read, one per row read",
        ),
        (
            "clr_metadata/mod.rs",
            "rows as usize",
            1,
            "the TypeSpec rows, held by open_root as every table's are",
        ),
        (
            "clr_metadata/mod.rs",
            "usize::from(stream_count)",
            1,
            "the stream headers, held to MAX_CLR_STREAMS before this line",
        ),
        (
            "clr_metadata/mod.rs",
            "owners as usize",
            1,
            "an owner table's rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "type_rows as usize",
            3,
            "the TypeDef rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "self.tables.rows(t::TYPE_REF) as usize",
            1,
            "the TypeRef rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "param_lists.len()",
            1,
            "one list per MethodDef row already read",
        ),
        (
            "clr_metadata/mod.rs",
            "range.len()",
            1,
            "a member list's range, which lists() held inside the member table's rows",
        ),
        (
            "clr_metadata/mod.rs",
            "field_lists[index].len()",
            1,
            "a member list's range, held inside the Field rows",
        ),
        (
            "clr_metadata/mod.rs",
            "method_lists[index].len()",
            1,
            "a member list's range, held inside the MethodDef rows",
        ),
        (
            "clr_metadata/mod.rs",
            "types.len()",
            1,
            "one name per TypeDef already read",
        ),
        (
            "clr_metadata/mod.rs",
            "full_name_len",
            1,
            "a full name's length, charged to MAX_CLR_HEAP_BYTES_COPIED on the line before",
        ),
        (
            "clr_metadata/mod.rs",
            "self.tables.rows(t::MEMBER_REF) as usize",
            1,
            "the MemberRef rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "self.tables.rows(t::CUSTOM_ATTRIBUTE) as usize",
            1,
            "the CustomAttribute rows, held by open_root",
        ),
        (
            "clr_metadata/mod.rs",
            "self.tables.rows(t::ASSEMBLY_REF) as usize",
            1,
            "the AssemblyRef rows, held by open_root",
        ),
        // --- pointer_tables/ (task FUZZ; the controller's addendum) ---
        (
            "pointer_tables/jump.rs",
            "positions",
            1,
            "Registry::reserve: the image's read budget, a count of decodes and not memory; the positions' bytes were read by bytes_at on the line before",
        ),
        (
            "pointer_tables/jump.rs",
            "entries - from",
            1,
            "Registry::reserve: the read budget, not memory; the entries' bytes were read by bytes_at above",
        ),
        (
            "pointer_tables/jump.rs",
            "held - have",
            1,
            "Registry::reserve: the read budget, not memory",
        ),
        (
            "pointer_tables/jump.rs",
            "more",
            1,
            "the targets past those the table holds, each an entry whose bytes the check read from the section (at most MAX_JUMP_TABLE_ENTRIES)",
        ),
        (
            "pointer_tables/scan.rs",
            "table.len()",
            4,
            "module.functions: the exception directory, already read",
        ),
        (
            "pointer_tables/scan.rs",
            "sorted.len()",
            1,
            "a unit's ranges, already held",
        ),
        (
            "pointer_tables/scan.rs",
            "chains.primary_of.len()",
            1,
            "the chain map, already held",
        ),
        (
            "pointer_tables/scan.rs",
            "ranges.len()",
            1,
            "the claims, already held",
        ),
        (
            "pointer_tables/scan.rs",
            "module.functions.len()",
            1,
            "the exception directory, already read",
        ),
        (
            "pointer_tables/scan.rs",
            "covered.len()",
            1,
            "the covered ranges, already held",
        ),
        (
            "pointer_tables/scan.rs",
            "usize::try_from(count.min(held)).unwrap_or(0)",
            1,
            "the Guard CF entries the table's section holds from the table on: the section's bytes are the module's, held (task FUZZ fixed this from the declared count; tests/fuzz_regressions/pointer_tables/ pins it)",
        ),
        (
            "pointer_tables/scan.rs",
            "n",
            3,
            "a data-scan run's slots, already held",
        ),
        // --- the minidump readers (task FUZZ; the controller's addendum) ---
        (
            "minidump_loader.rs",
            "count.min(64)",
            1,
            "at most 64, a constant; the group list grows past it only as groups are read",
        ),
        (
            "minidump_streams.rs",
            "could_hold( number_of_descriptors, size_of_descriptor.saturating_add(size_of_native_descriptor), )",
            1,
            "capped by could_hold at the stream's bytes over the descriptor stride: no more descriptors than the stream, which is held, has room for",
        ),
        (
            "minidump_streams.rs",
            "could_hold(entry_count, size_of_function_entry)",
            1,
            "capped by could_hold at the stream's bytes over the 12-byte entry: no more entries than the stream, which is held, has room for",
        ),
        // --- the rest of rdex (task FUZZ) ---
        (
            "apiset.rs",
            "count as usize",
            2,
            "the entry and hash-table counts, each checked by range() on the line before to fit in the map, whose bytes are held",
        ),
        (
            "apiset.rs",
            "value_count as usize",
            1,
            "an entry's value count, checked by range() against the map's held bytes on the line before",
        ),
        (
            "cancel.rs",
            "self.len.clamp(Self::FIRST, Self::CHUNK)",
            1,
            "one chunk of Chunked: at most CHUNK, and no more than the list already holds",
        ),
        (
            "cancel.rs",
            "len",
            2,
            "the elements of slices already held (lay_out_under; the merge of a sort under a checkpoint)",
        ),
        (
            "executor.rs",
            "size",
            1,
            "the return block the caller asked for (ReturnKind::ViaHiddenPointer), not a size the guest or a file declares",
        ),
        (
            "fastcall.rs",
            "data.len() * 2",
            1,
            "the caller's FString, two bytes a character",
        ),
        (
            "fastcall.rs",
            "args.len() + 1",
            1,
            "the caller's arguments, and the return slot",
        ),
        (
            "fastcall.rs",
            "size",
            1,
            "the return block the caller asked for",
        ),
        (
            "function_map/discovery.rs",
            "functions: usize",
            1,
            "FunctionRanges::with_capacity's own signature, which the text scan reads as a call",
        ),
        (
            "function_map/discovery.rs",
            "functions + 1",
            1,
            "the function extents already built (function_map.rs, its one caller, passes extents.len())",
        ),
        (
            "function_map/discovery.rs",
            "functions",
            1,
            "the function extents already built",
        ),
        (
            "function_map/discovery.rs",
            "ranges.len()",
            1,
            "ranges already held",
        ),
        (
            "function_map/discovery.rs",
            "entries",
            2,
            "the relocation entries already read, each two bytes of .reloc",
        ),
        (
            "function_map/discovery.rs",
            "size.div_ceil(64)",
            1,
            "one bit per byte of the loaded image, which is held",
        ),
        (
            "pe_cxx_eh.rs",
            "cont_count",
            1,
            "a handler's continuation count, 0 to 2 by the format (a larger code is refused above)",
        ),
        (
            "pe_debug.rs",
            "count as usize",
            1,
            "at most MAX_DEBUG_ENTRIES (64), refused above it before this line",
        ),
        (
            "pe_debug.rs",
            "size as usize",
            1,
            "a payload at most MAX_DEBUG_PAYLOAD_SIZE (64 KiB), refused above it before this line",
        ),
        (
            "pe_dvrt.rs",
            "entries.len() / width",
            1,
            "a block's entry bytes, held",
        ),
        (
            "pe_identity.rs",
            "imports.len()",
            1,
            "an import list already read",
        ),
        (
            "pe_image.rs",
            "size_of_image as usize",
            1,
            "NOT bytes present: the image as the loader maps it, SizeOfImage bytes, which load() holds to MAX_IMAGE_SIZE (1 GiB) before this line — a file of a few KiB may declare it. Bounded by the ceiling only; a sparse image is follow-up FUZZ-F1",
        ),
        (
            "pe_image.rs",
            "size",
            1,
            "NOT bytes present: from_pages's image, SizeOfImage from the mapped headers, which mapped_headers holds to MAX_IMAGE_SIZE — bounded by the ceiling only; follow-up FUZZ-F1",
        ),
        (
            "pe_image.rs",
            "section_table.len()",
            1,
            "the section headers already parsed",
        ),
        (
            "pe_image.rs",
            "pages.div_ceil(64) as usize",
            1,
            "one bit per page of the image, which is held",
        ),
        (
            "pe_imports_rebuild.rs",
            "groups.len()",
            2,
            "the import groups already built from slots read",
        ),
        (
            "pe_imports_rebuild.rs",
            "total",
            1,
            "the directory the builder lays out from the groups it holds",
        ),
        (
            "pe_inspect.rs",
            "section_table.len()",
            1,
            "the section headers already parsed",
        ),
        (
            "pe_resources.rs",
            "len as usize",
            1,
            "a fixed-size header or a name of at most 65,535 UTF-16 units (its length is a u16), checked to lie in the directory on the line before",
        ),
        (
            "pe_rich.rs",
            "pair_count",
            1,
            "the whole pairs of the Rich body, which is held, and at most MAX_RICH_ENTRIES",
        ),
        ("pe_seh.rs", "members.len()", 1, "members already read"),
        (
            "peb.rs",
            "length",
            1,
            "a UNICODE_STRING's Length, refused above MAX_LDR_NAME_BYTES (4 KiB) before this line",
        ),
        (
            "rtti/itanium.rs",
            "tis.len()",
            1,
            "the type infos already found",
        ),
        (
            "rtti/itanium.rs",
            "n",
            6,
            "the classes already found, at most MAX_RTTI_CLASSES",
        ),
        (
            "rtti/itanium.rs",
            "groups.len()",
            1,
            "the vtable groups already found",
        ),
        (
            "rtti/mod.rs",
            "self.len()",
            1,
            "the hierarchy's classes, held",
        ),
        (
            "rtti/mod.rs",
            "n",
            4,
            "the hierarchy's classes, held (the fourth: `all_bases.resize(n, ..)`, one list per class, found by the resize form, task FUZZ fix round 1)",
        ),
        (
            "rtti/msvc.rs",
            "n",
            9,
            "the classes already found, at most MAX_RTTI_CLASSES",
        ),
        (
            "rtti/msvc.rs",
            "cols.len()",
            3,
            "the complete object locators already found",
        ),
        (
            "rtti/rust.rs",
            "bytes.len() / width",
            1,
            "a section's words, whose bytes are held",
        ),
        (
            "rtti/scan.rs",
            "order.len()",
            1,
            "a permutation of a list held",
        ),
        (
            "rtti/scan.rs",
            "entries.len()",
            1,
            "the Guard CF table already read",
        ),
        (
            "rtti/scan.rs",
            "(end - rva) as usize",
            1,
            "NOT bytes present: a section's mapped extent, up to SizeOfImage from the mapped headers (MAX_IMAGE_SIZE), in the module view from_memory builds — bounded by the ceiling only; follow-up FUZZ-F1",
        ),
        (
            "vm_context.rs",
            "padding_size",
            1,
            "at most 15 bytes of alignment padding",
        ),
        (
            "win32_call.rs",
            "size",
            1,
            "the return block the caller asked for",
        ),
        (
            "winapi/exceptions.rs",
            "count",
            2,
            "NumberParameters, held to EXCEPTION_MAXIMUM_PARAMETERS (15) on the line before",
        ),
        (
            "winapi/heap.rs",
            "committed as usize",
            1,
            "a block of the heap region placed at install (at most its size, mapped guest memory the engine holds)",
        ),
        (
            "winapi/heap.rs",
            "(bytes - block.requested) as usize",
            1,
            "inside a block the heap already committed, in its region",
        ),
        (
            "winapi/heap.rs",
            "carried as usize",
            1,
            "the smaller of a block's request and its new size, inside the heap region",
        ),
        (
            "winapi/heap.rs",
            "(bytes - carried) as usize",
            1,
            "inside the block allocate() just placed in the heap region",
        ),
        (
            "winapi/mod.rs",
            "name, Some(abi)",
            1,
            "TrampolineTable::reserve: a trampoline slot for one name, not memory sized by a count",
        ),
        (
            "winapi/mod.rs",
            "name, None",
            1,
            "TrampolineTable::reserve: a trampoline slot for one name",
        ),
        (
            "winapi/object.rs",
            "count as usize",
            1,
            "WaitForMultipleObjects' count, refused above MAXIMUM_WAIT_OBJECTS (64) before this line",
        ),
        (
            "winapi/trampoline.rs",
            "self.region_size",
            1,
            "the trampoline region's size, the table's own configuration",
        ),
        ("zero_fill.rs", "ranges.len()", 1, "ranges already held"),
        // --- task FUZZ fix round 1: the code after a mid-file test module
        // (review I1) and the `resize` / `repeat` forms (review M3) ---
        (
            "function_map.rs",
            "table.len()",
            3,
            "the .pdata entries already read into `table`, one flag or state byte per entry",
        ),
        (
            "function_map.rs",
            "starts.len()",
            2,
            "the function starts already collected, one Function each",
        ),
        (
            "function_map.rs",
            "extents.len()",
            1,
            "the extents already built, one range list entry each",
        ),
        (
            "function_map.rs",
            "extents.len() + fragments.values().map(Vec::len).sum::<usize>()",
            1,
            "the extents and the fragments already built, one range each",
        ),
        (
            "function_map.rs",
            "data.len() * 2",
            1,
            "two boundaries per data symbol already held",
        ),
        (
            "minidump_memory.rs",
            "regions.len()",
            1,
            "one protection source per region already built (a test constructor)",
        ),
        (
            "minidump_modules.rs",
            "spans.len()",
            2,
            "the spans already collected and sorted",
        ),
        (
            "minidump_modules.rs",
            "addresses.len()",
            1,
            "one answer per address the caller holds",
        ),
        (
            "pe_exception.rs",
            "usize::from(count) * UNWIND_CODE_SIZE as usize",
            1,
            "UNWIND_INFO's CountOfCodes, a u8: at most 255 two-byte slots, 510 bytes",
        ),
        (
            "pe_exports.rs",
            "addresses.len()",
            1,
            "one export per address already read from the address table",
        ),
        (
            "pe_imports.rs",
            "(chunk_end - at) as usize",
            1,
            "a string read a chunk at a time: at most one STRING_CHUNK page, and the first chunk STRING_FIRST_CHUNK",
        ),
        (
            "pe_imports.rs",
            "imports.len()",
            1,
            "one IAT entry per import already resolved",
        ),
        (
            "read_in_pieces.rs",
            "start + piece",
            1,
            "the buffer grown by one PIECE (a page) after the pieces before it were read: at most twice what the memory gave",
        ),
    ];

    /// **No reader in `rdex/src/` reserves memory from a count the file
    /// declares** (task R9 slice T2 fix round 2, the owner's structural
    /// guard, for `clr_metadata/`; task FUZZ extended it to every reader of
    /// rdex). Round 0 of that slice reserved each array's declared count
    /// before reading an element: sixteen nested arrays each claiming every
    /// byte left held 33.5 MB at the failure of a 64 KiB value whose ceiling
    /// promised 3 MiB, and T1's signature decoder did the same (4.1 MB, fix
    /// round 2). A ceiling that bounds the result and not the work in flight
    /// is T1's I2 again; this makes the class visible where it is written.
    ///
    /// Every `with_capacity(n)`, `.reserve(n)`, `.reserve_exact(n)` and
    /// `vec![x; n]` under `rdex/src/` must have a compile-time size or an
    /// entry in [`RDEX_RESERVATIONS_REVIEWED`] saying why `n` is bounded by
    /// bytes already present.
    ///
    /// The walk is recursive: a module grown into a subdirectory
    /// (`clr_metadata/x/y.rs`) is scanned too.
    ///
    /// **What it does not see**, being a text scan: a reservation through a
    /// helper or another form (`Vec::from_iter` over a declared range,
    /// `iter::repeat(..).take(n).collect()`, `resize(n, ..)`,
    /// `String::from_utf8(vec_of_len_n)` built elsewhere); code after a
    /// `#[cfg(test)]` line; the rest of a line after a `//` inside a string
    /// literal; and whether a reviewed size really is bounded — the entry's
    /// reason is a claim a reviewer checks. It sees a reviewed site edited
    /// in place so that its size now comes from a declared count under the
    /// same name (the count of sites is unchanged): the review of a change
    /// to a reviewed line is the reviewer's, not the scan's. A renamed
    /// variable leaves its entry matching fewer sites, which fails. A
    /// compile-time size of any magnitude passes: a constant size is taken
    /// as reviewed by its definition (`vec![x; MAX_CLR_TABLE_ROWS as usize]`
    /// would pass here, and is judged where the constant is written). A
    /// method of another type spelled `reserve` (the read budget's
    /// `Registry::reserve`, the trampoline table's) is found too, and its
    /// entry says it is not memory.
    #[test]
    fn no_rdex_reader_reserves_from_a_count_the_file_declares() {
        let dir = workspace_root().join("rdex/src");
        let mut files: Vec<PathBuf> = Vec::new();
        let mut pending = vec![dir.clone()];
        while let Some(at) = pending.pop() {
            for entry in std::fs::read_dir(&at)
                .unwrap_or_else(|error| panic!("reading {}: {error}", at.display()))
                .filter_map(Result::ok)
            {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    files.push(path);
                }
            }
        }
        files.sort();
        assert!(
            files.len() >= 60,
            "the scan found {} files in rdex/src; a scan that found nothing to scan proves nothing",
            files.len()
        );
        // The files of `#[cfg(test)] mod name;` modules hold tests only:
        // `a.rs` declaring `mod t;` is `a/t.rs`; `mod.rs` or `lib.rs`
        // declaring it is `t.rs` beside it.
        let mut test_only: Vec<PathBuf> = Vec::new();
        for path in &files {
            let text = std::fs::read_to_string(path).expect("reading a source file");
            for module in production_code(&text).1 {
                let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                let parent = path.parent().expect("a file has a directory");
                let base = if stem == "mod" || stem == "lib" {
                    parent.to_path_buf()
                } else {
                    parent.join(stem)
                };
                let file = base.join(format!("{module}.rs"));
                let dir = base.join(&module).join("mod.rs");
                assert!(
                    file.is_file() || dir.is_file(),
                    "{} declares #[cfg(test)] mod {module}; and neither {} nor {} exists: the scan would not know which file to leave out",
                    path.display(),
                    file.display(),
                    dir.display()
                );
                test_only.push(if file.is_file() { file } else { dir });
            }
        }
        files.retain(|f| !test_only.contains(f));
        let mut offences = Vec::new();
        let mut matched = vec![0usize; RDEX_RESERVATIONS_REVIEWED.len()];
        let mut sites = 0usize;
        for path in &files {
            let name = path
                .strip_prefix(&dir)
                .expect("under rdex/src")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(path).expect("reading a source file");
            for r in reservations_in(&text) {
                sites += 1;
                if is_compile_time_size(&r.size) {
                    continue;
                }
                match RDEX_RESERVATIONS_REVIEWED
                    .iter()
                    .position(|&(file, size, _, _)| file == name && size == r.size)
                {
                    Some(i) => matched[i] += 1,
                    None => offences.push(format!(
                        "rdex/src/{name}:{}: {}{}{}",
                        r.line,
                        r.call,
                        r.size,
                        if r.call.starts_with("vec") { "]" } else { ")" }
                    )),
                }
            }
        }
        assert!(
            sites > 100,
            "the scan found {sites} reservation sites; it is not reading the code"
        );
        assert!(
            offences.is_empty(),
            "{} reservation(s) in rdex/src size memory by a value that is not a compile-time constant and is not reviewed. A count the file declares must never size a reservation: nested lists may each claim every byte left, and a value that then fails holds all of them (task R9 slice T2: 33.5 MB for a 64 KiB value; task FUZZ: 8 MB for a 28-byte pointer_tables input). Grow the list as its entries decode (Vec::new and push). If the size is already proved against the bytes present (a table's rows after open_root, a list already read), add an entry to RDEX_RESERVATIONS_REVIEWED in xtask/src/main.rs with the reason:\n{}",
            offences.len(),
            offences.join("\n")
        );
        let miscounted: Vec<String> = RDEX_RESERVATIONS_REVIEWED
            .iter()
            .zip(&matched)
            .filter(|((_, _, reviewed, _), found)| *reviewed != **found)
            .map(|((file, size, reviewed, _), found)| {
                format!(
                    "rdex/src/{file}: `{size}` reviewed at {reviewed} site(s), found at {found}"
                )
            })
            .collect();
        assert!(
            miscounted.is_empty(),
            "RDEX_RESERVATIONS_REVIEWED entries whose reviewed site count no longer matches the code. More sites: a new reservation reuses a reviewed spelling and has not been reviewed itself (review it, then raise the count, or grow the list as it decodes). Fewer: the code changed and the entry must follow it (lower the count, or remove the entry):\n{}",
            miscounted.join("\n")
        );
    }

    /// A test module in the middle of a file hides nothing after it (task
    /// FUZZ fix round 1, review I1: the scan used to stop at the first
    /// `#[cfg(test)]` line, and five readers had one on a helper or a module
    /// halfway down, with production code — and three declared-size
    /// reservations — after it). Only the module's own span is left out; a
    /// `#[cfg(test)]` on anything else hides nothing.
    #[test]
    fn a_reservation_after_a_mid_file_test_module_is_found() {
        let wc = ["with_", "capacity("].concat();
        let source = format!(
            "fn a() {{ let v = Vec::{wc}first); }}\n#[cfg(test)]\nmod tests {{\n    fn t() {{ let s = \"}}\"; let c = '}}'; let v = Vec::{wc}inside); }}\n}}\n#[cfg(test)]\nfn helper() {{}}\nfn b() {{ let v = Vec::{wc}after_the_module); }}\n"
        );
        let sizes: Vec<(usize, String)> = reservations_in(&source)
            .into_iter()
            .map(|r| (r.line, r.size))
            .collect();
        assert_eq!(
            sizes,
            vec![
                (1, "first".to_string()),
                (8, "after_the_module".to_string())
            ]
        );
    }

    /// The other ways to size memory by a value (review M3): `resize`,
    /// `resize_with`, `repeat(..).take(n)` and `repeat_n(.., n)`, besides
    /// `with_capacity`, `reserve`, `reserve_exact` and `vec![x; n]`.
    #[test]
    fn every_sizing_form_is_found() {
        let source = [
            "buf.re",
            "size(declared as usize, 0);\n",
            "buf.re",
            "size_with(rows, Default::default);\n",
            "let v: Vec<u8> = std::iter::re",
            "peat(0).take(count).collect();\n",
            "let w: Vec<u8> = std::iter::re",
            "peat_n(0, n).collect();\n",
        ]
        .concat();
        let found: Vec<(usize, &str, String)> = reservations_in(&source)
            .into_iter()
            .map(|r| (r.line, r.call, r.size))
            .collect();
        assert_eq!(
            found,
            vec![
                (1, ".resize(", "declared as usize".to_string()),
                (2, ".resize_with(", "rows".to_string()),
                (3, "repeat(_).take(", "count".to_string()),
                (4, "repeat_n(_, ", "n".to_string()),
            ]
        );
    }

    /// The scan's shapes, built at run time so this file holds no example
    /// of its own.
    #[test]
    fn a_reservation_is_found_in_each_shape_and_a_constant_is_told_apart() {
        let wc = ["with_", "capacity("].concat();
        let source = format!(
            "let a = Vec::{wc}count as usize);\nlet b = Vec::{wc}\n    64,\n);\nv.reserve(n.min(left));\nlet c = vec![None; type_rows as usize];\nlet d = vec![0u8; MAX_X];\n// Vec::{wc}hidden)\nlet e = vec![1, 2, 3];\n#[cfg(test)]\nlet f = Vec::{wc}later);\n#[cfg(test)]\nmod t {{ let g = Vec::{wc}in_a_test_module); }}\n"
        );
        let found = reservations_in(&source);
        let sizes: Vec<(usize, &str)> = found.iter().map(|r| (r.line, r.size.as_str())).collect();
        assert_eq!(
            sizes,
            vec![
                (1, "count as usize"),
                (2, "64"),
                (5, "n.min(left)"),
                (6, "type_rows as usize"),
                (7, "MAX_X"),
                (11, "later"),
            ]
        );
        assert!(!is_compile_time_size("count as usize"));
        assert!(!is_compile_time_size("n.min(left)"));
        assert!(!is_compile_time_size("length"));
        assert!(is_compile_time_size("64"));
        assert!(is_compile_time_size("64usize"));
        assert!(is_compile_time_size("MAX_X"));
        assert!(is_compile_time_size("MAX_X as usize"));
    }

    // --- The vendored crates are upstream plus their `rdex.patch` (task FUZZ
    // fix round 1, the owner's vendor hygiene) -------------------------------

    /// Each vendored crate: its directory, and the released crate it is,
    /// as the cargo registry names its unpacked source (`name-version`).
    /// Both are dev-dependencies of their vendored crate under their own
    /// names (`tests/upstream_equivalence.rs`), so a workspace build has
    /// fetched them into the registry.
    const VENDORED: &[(&str, &str)] = &[
        ("vendor/cpp_demangle", "cpp_demangle-0.5.1"),
        ("vendor/msvc-demangler", "msvc-demangler-0.11.0"),
    ];

    /// Upstream files kept whole under another name: `(vendored, upstream)`.
    const VENDOR_UPSTREAM_COPIES: &[(&str, &str)] = &[
        ("Cargo.toml.upstream", "Cargo.toml.orig"),
        ("README.upstream.md", "README.md"),
    ];

    /// Upstream files rdex replaced whole with its own (the renamed manifest,
    /// the README that says what changed), and the patch itself.
    const VENDOR_RDEX_OWN: &[&str] = &["Cargo.toml", "README.md", "rdex.patch"];

    /// The unpacked source of `name_version` in the cargo registry.
    fn registry_source(name_version: &str) -> Option<PathBuf> {
        let home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .or_else(|| std::env::var_os("HOME"))
                    .map(|h| PathBuf::from(h).join(".cargo"))
            })?;
        let src = home.join("registry").join("src");
        let mut indexes: Vec<PathBuf> = std::fs::read_dir(&src)
            .ok()?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        indexes.sort();
        indexes
            .into_iter()
            .map(|index| index.join(name_version))
            .find(|dir| dir.is_dir())
    }

    /// Every file under `dir`, as `/`-separated paths relative to it.
    fn files_under(dir: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(at) = pending.pop() {
            for entry in std::fs::read_dir(&at)
                .unwrap_or_else(|e| panic!("reading {}: {e}", at.display()))
                .filter_map(Result::ok)
            {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let rel = path.strip_prefix(dir).expect("under the walk's root");
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
        out.sort();
        out
    }

    /// One hunk of a unified diff: where it starts in the old file, and its
    /// lines as `(' ' | '-' | '+', text)`.
    #[derive(Debug)]
    struct Hunk {
        old_start: usize,
        lines: Vec<(char, String)>,
    }

    /// A unified diff (`diff -u --label a/F --label b/F`) as its hunks per
    /// file, keyed by the path after `b/`. A `\ No newline` marker is
    /// refused: every patched file ends with a newline.
    fn parse_unified_diff(
        text: &str,
    ) -> Result<std::collections::BTreeMap<String, Vec<Hunk>>, String> {
        let mut files: std::collections::BTreeMap<String, Vec<Hunk>> =
            std::collections::BTreeMap::new();
        let mut current: Option<String> = None;
        for (n, line) in text.lines().enumerate() {
            if let Some(path) = line.strip_prefix("+++ b/") {
                let path = path.trim_end().to_string();
                files.entry(path.clone()).or_default();
                current = Some(path);
            } else if line.starts_with("--- ") {
                continue;
            } else if let Some(header) = line.strip_prefix("@@ -") {
                let file = current
                    .as_ref()
                    .ok_or_else(|| format!("line {}: a hunk before any file", n + 1))?;
                let old = header.split(' ').next().unwrap_or("");
                let old_start: usize = old
                    .split(',')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| format!("line {}: a hunk header without a start", n + 1))?;
                files.get_mut(file).expect("entered above").push(Hunk {
                    old_start,
                    lines: Vec::new(),
                });
            } else if line.starts_with('\\') {
                return Err(format!("line {}: a file without a final newline", n + 1));
            } else {
                let file = current
                    .as_ref()
                    .ok_or_else(|| format!("line {}: text before any file", n + 1))?;
                let hunk = files
                    .get_mut(file)
                    .and_then(|h| h.last_mut())
                    .ok_or_else(|| format!("line {}: text before any hunk", n + 1))?;
                let mut chars = line.chars();
                let kind = chars.next().unwrap_or(' ');
                if !matches!(kind, ' ' | '-' | '+') {
                    return Err(format!("line {}: `{line}` is no diff line", n + 1));
                }
                hunk.lines.push((kind, chars.as_str().to_string()));
            }
        }
        Ok(files)
    }

    /// The upstream line numbers of each run of changed lines in `hunk` — a
    /// maximal run of `-` and `+` lines between context lines — that adds
    /// no line saying `rdex`. A marker is owed per run, not per hunk: an
    /// unmarked edit three lines from a marked one shares its hunk and would
    /// otherwise ride on its marker (task FUZZ fix round 2, re-review R-N2).
    /// A run that only deletes carries its marker as an added comment line.
    fn unmarked_runs(hunk: &Hunk) -> Vec<usize> {
        let mut out = Vec::new();
        let mut old = hunk.old_start;
        let mut run: Option<(usize, bool)> = None;
        for (kind, text) in &hunk.lines {
            match kind {
                ' ' => {
                    if let Some((at, false)) = run.take() {
                        out.push(at);
                    }
                    old += 1;
                }
                _ => {
                    let (_, marked) = run.get_or_insert((old, false));
                    *marked |= *kind == '+' && text.contains("rdex");
                    if *kind == '-' {
                        old += 1;
                    }
                }
            }
        }
        if let Some((at, false)) = run {
            out.push(at);
        }
        out
    }

    /// `original` with `hunks` applied, every context and removed line
    /// checked against it.
    fn apply_hunks(original: &str, hunks: &[Hunk]) -> Result<String, String> {
        let old: Vec<&str> = original.lines().collect();
        let mut out: Vec<&str> = Vec::new();
        let mut at = 0usize;
        for hunk in hunks {
            let start = hunk.old_start.saturating_sub(1);
            if start < at || start > old.len() {
                return Err(format!("a hunk at line {} out of order", hunk.old_start));
            }
            out.extend_from_slice(&old[at..start]);
            at = start;
            for (kind, text) in &hunk.lines {
                match kind {
                    ' ' | '-' => {
                        if old.get(at) != Some(&text.as_str()) {
                            return Err(format!(
                                "line {} is `{}` upstream, and the patch says `{text}`",
                                at + 1,
                                old.get(at).unwrap_or(&"<end of file>")
                            ));
                        }
                        if *kind == ' ' {
                            out.push(text);
                        }
                        at += 1;
                    }
                    _ => out.push(text),
                }
            }
        }
        out.extend_from_slice(&old[at..]);
        let mut text = out.join("\n");
        text.push('\n');
        Ok(text)
    }

    /// Each vendored crate is its upstream release plus `rdex.patch`, and
    /// nothing else (the owner's rule for both demanglers, task FUZZ fix
    /// round 1):
    ///
    /// * every upstream file it keeps is upstream's bytes with the patch
    ///   applied, so a change the patch does not carry fails, and so does a
    ///   hunk the file does not have;
    /// * every hunk adds a line that says `rdex`, so a change without its
    ///   marker fails — and a marker without its hunk too, since the file
    ///   would no longer be upstream plus the patch;
    /// * the upstream README and manifest are kept whole under their
    ///   `.upstream` names;
    /// * every file rdex added says `rdex` in its first ten lines;
    /// * every upstream file it dropped is named in its README.
    ///
    /// The mechanism is the patch applied, not the patch diffed: applying a
    /// unified diff is a few lines with no dependency, and it checks the
    /// same thing, since two patches that apply to the same upstream and
    /// give the same bytes are the same change.
    #[test]
    fn every_vendored_crate_is_its_upstream_release_plus_its_rdex_patch() {
        let root = workspace_root();
        let mut problems = Vec::new();
        for &(dir, name_version) in VENDORED {
            let vendored = root.join(dir);
            let Some(upstream) = registry_source(name_version) else {
                panic!(
                    "{name_version} is not in the cargo registry: it is {dir}'s dev-dependency, so `cargo fetch` (or any workspace build) puts it there"
                );
            };
            let (name, version) = name_version.rsplit_once('-').expect("name-version");
            let manifest = std::fs::read_to_string(vendored.join("Cargo.toml")).expect("manifest");
            assert!(
                manifest.contains(&format!("package = \"{name}\", version = \"={version}\"")),
                "{dir}/Cargo.toml does not pin {name} ={version} as its upstream dev-dependency"
            );
            let patch_text =
                std::fs::read_to_string(vendored.join("rdex.patch")).expect("rdex.patch");
            let patch =
                parse_unified_diff(&patch_text).unwrap_or_else(|e| panic!("{dir}/rdex.patch: {e}"));
            let theirs = files_under(&upstream);
            let ours = files_under(&vendored);
            for rel in &ours {
                let text = std::fs::read(vendored.join(rel)).expect("a vendored file");
                if let Some(&(_, from)) = VENDOR_UPSTREAM_COPIES.iter().find(|(v, _)| v == rel) {
                    if std::fs::read(upstream.join(from)).ok().as_deref() != Some(text.as_slice()) {
                        problems.push(format!("{dir}/{rel} is not upstream's {from}"));
                    }
                    continue;
                }
                let own = VENDOR_RDEX_OWN.contains(&rel.as_str()) || !theirs.contains(rel);
                if own {
                    let is_text = [".rs", ".md", ".toml"].iter().any(|e| rel.ends_with(e));
                    let head: String = String::from_utf8_lossy(&text)
                        .lines()
                        .take(10)
                        .collect::<Vec<_>>()
                        .join("\n");
                    if is_text && !head.contains("rdex") {
                        problems.push(format!(
                            "{dir}/{rel} is rdex's own file and does not say so (`rdex` in its first ten lines)"
                        ));
                    }
                    if patch.contains_key(rel) {
                        problems.push(format!(
                            "{dir}/rdex.patch patches {rel}, which is rdex's own"
                        ));
                    }
                    continue;
                }
                let original = std::fs::read_to_string(upstream.join(rel)).expect("upstream text");
                let expected = match patch.get(rel) {
                    Some(hunks) => match apply_hunks(&original, hunks) {
                        Ok(text) => text,
                        Err(e) => {
                            problems.push(format!("{dir}/rdex.patch does not apply to {rel}: {e}"));
                            continue;
                        }
                    },
                    None => original,
                };
                if expected.as_bytes() != text.as_slice() {
                    problems.push(format!(
                        "{dir}/{rel} is not upstream's {rel} plus rdex.patch: a change the patch does not carry, or a hunk the file does not"
                    ));
                }
                for hunk in patch.get(rel).map(Vec::as_slice).unwrap_or(&[]) {
                    for line in unmarked_runs(hunk) {
                        problems.push(format!(
                            "{dir}/rdex.patch: the change at {rel}:{line} (upstream's line) adds no line that says `rdex`: every run of changed lines carries its own marker, not only its hunk"
                        ));
                    }
                }
            }
            for rel in patch.keys() {
                if !ours.contains(rel) {
                    problems.push(format!(
                        "{dir}/rdex.patch patches {rel}, which the crate does not have"
                    ));
                }
            }
            let readme = std::fs::read_to_string(vendored.join("README.md")).expect("README.md");
            for rel in &theirs {
                let copied = VENDOR_UPSTREAM_COPIES.iter().any(|(_, from)| from == rel);
                if rel == ".cargo-ok" || copied || ours.contains(rel) {
                    continue;
                }
                if !readme.contains(rel.as_str()) {
                    problems.push(format!(
                        "{dir} drops upstream's {rel} and its README.md does not name it"
                    ));
                }
            }
        }
        assert!(
            problems.is_empty(),
            "the vendored crates are not their upstream release plus rdex.patch. Regenerate the patch from the registry's copy (vendor/<crate>/README.md, \"Re-applying on an upstream update\"), mark each change `rdex:`, and name every dropped file:\n{}",
            problems.join("\n")
        );
    }

    /// The patch reader and applier on a patch built here: an applied hunk
    /// gives the new text; a context line that does not match is refused.
    #[test]
    fn a_unified_diff_applies_and_a_wrong_context_is_refused() {
        let original = "a\nb\nc\nd\n";
        let patch = "--- a/f.rs\n+++ b/f.rs\n@@ -1,3 +1,4 @@\n a\n-b\n+B // rdex\n+b2\n c\n";
        let hunks = parse_unified_diff(patch).expect("parses");
        assert_eq!(
            apply_hunks(original, &hunks["f.rs"]).expect("applies"),
            "a\nB // rdex\nb2\nc\nd\n"
        );
        let wrong = apply_hunks("a\nX\nc\nd\n", &hunks["f.rs"]);
        assert!(wrong.is_err(), "{wrong:?}");
    }

    /// Every run of changed lines owes its own marker (fix round 2, R-N2):
    /// an unmarked edit two lines from a marked one, in the same hunk, is
    /// named by its upstream line; a deletion-only run is unmarked unless it
    /// adds a marker line; a marked run passes.
    #[test]
    fn each_run_of_changed_lines_carries_its_own_marker() {
        let patch =
            "--- a/f.rs\n+++ b/f.rs\n@@ -1,6 +1,6 @@\n a\n-b\n+B // rdex\n c\n-d\n+D\n e\n-f\n";
        let hunks = parse_unified_diff(patch).expect("parses");
        assert_eq!(unmarked_runs(&hunks["f.rs"][0]), vec![4, 6]);
        let marked = "--- a/f.rs\n+++ b/f.rs\n@@ -1,4 +1,5 @@\n a\n-b\n+B // rdex\n c\n-d\n+// rdex: d removed\n";
        let hunks = parse_unified_diff(marked).expect("parses");
        assert_eq!(unmarked_runs(&hunks["f.rs"][0]), Vec::<usize>::new());
    }
}
