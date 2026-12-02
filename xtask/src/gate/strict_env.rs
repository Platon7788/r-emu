//! The strict-mode variable of every oracle in the workspace.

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
pub(crate) const ORACLE_STRICT_ENV: &[(&str, &str)] = &[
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
    // turn into a failure. `rdex/tests/peb_teb_host_oracle.rs` (task
    // PEB-TEB64) reads it too, and needs MSVC `cl.exe` for both widths.
    ("RDEX_REQUIRE_WOW64_ORACLE", "1"),
    // `rdex/tests/win32_abi_oracle.rs`'s gate — Stage 6.5, 6.6 and 6.7. The
    // seventh Windows-only entry, and it needs **three** things `cfg!(windows)`
    // cannot see, which is why its skip message names which one is missing:
    // the Windows SDK's x86 import libraries (the only record of the
    // `_Name@N` decoration the 92 `__stdcall` argument counts are checked
    // against), the `i686-pc-windows-msvc` target (there is otherwise no
    // compiler-emitted 32-bit code to compare placement with), and the ability
    // to run the resulting fixed i686 witness under Windows.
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
    // `rdex/tests/module_set_host_oracle.rs`'s gate — task MODSRC, the
    // authoritative module set (`MinidumpLoader::module_set`). Its reference is
    // this process's own loader through `K32EnumProcessModules` plus three
    // allocations it makes before writing the dumps: a DLL's *mapped* image in
    // executable memory (a manual map), the same DLL's *file* bytes in
    // read-write memory, and those file bytes in executable memory — the case
    // where the memory manager's answer and the layout test's disagree, which is
    // what proves which one decides. Its own variable rather than
    // `RDEX_REQUIRE_CALL_STACK_ORACLE`'s, which covers the hidden-module door:
    // a host that can write a dump of itself but cannot reserve the three
    // adjacent protections would otherwise skip this file in silence. Windows
    // x86-64 only.
    ("RDEX_REQUIRE_MODULE_SET_ORACLE", "1"),
    // `rdex/tests/module_source_parity_oracle.rs`'s gate — task ARCH-AUDIT-3a.
    // Its references are the committed coverage samples (`deep64.list`,
    // `deep32.list`): each read by a reader's file door, mapped into memory
    // and read by its memory door, read back out of that memory, and read
    // again with one page under a directory removed. Windows x86-64 only;
    // unset elsewhere every comparison would skip and the gate would still be
    // green.
    ("RDEX_REQUIRE_MODULE_SOURCE_PARITY_ORACLE", "1"),
    // `rdex/tests/loaded_image_host_oracle.rs`'s gate — task ARCH-AUDIT-2a0.
    // Its reference is the live memory of three processes (this test process,
    // a `System32\rundll32.exe` child and a `SysWOW64\rundll32.exe` child),
    // every module compared byte for byte with its file mapped at the same
    // base, and the oracle's own DLL built by `cl.exe` at both widths.
    // Windows x86-64 with the compilers; unset elsewhere every comparison
    // would skip and the gate would still be green.
    ("RDEX_REQUIRE_LOADED_IMAGE_ORACLE", "1"),
    // `rdex/tests/old_disk_view_pin.rs`'s gate — task ARCH-AUDIT-2a1. Its
    // references are the record written at the pin commit
    // (`old_disk_view.recorded`, over synthetic dumps of this host's System32
    // and SysWOW64 DLLs) and the view's documented rule restated from public
    // items, over those dumps and a MiniDumpNormal dump of the test process.
    // Windows x86-64 only; unset elsewhere it would skip and the gate would
    // still be green.
    ("RDEX_REQUIRE_OLD_DISK_VIEW_PIN", "1"),
    // `rdex/tests/snapshot_parity_oracle.rs`'s gate — task ARCH-AUDIT-2a1, the
    // process snapshot's dump leg. Its references are this host's System32 and
    // SysWOW64 modules and synthetic ones, each captured as file pieces: what
    // a byte of the file is, the snapshot's origin must say, and a read must
    // honour. Windows x86-64 only; unset elsewhere it would skip and the gate
    // would still be green.
    ("RDEX_REQUIRE_SNAPSHOT_PARITY_ORACLE", "1"),
    // `rdex/tests/cross_capture_host_oracle.rs`'s gate — task ARCH-AUDIT-2a1's
    // acceptance (ORC-1a). Its reference is one parked process captured three
    // ways (live reads as pieces, a full dump, a normal dump), at both widths:
    // the x86 leg needs the 32-bit writer built by the x86 `cl.exe`. Windows
    // x86-64 with the compilers; unset elsewhere it would skip and the gate
    // would still be green.
    ("RDEX_REQUIRE_CROSS_CAPTURE_ORACLE", "1"),
    // `rdex/src/piece_memory.rs`'s share leg — task ARCH-AUDIT-2a1 fix round
    // 2 (review fix-1 N4). Its reference is this host's administrative share
    // of the drive the test's file is on (`\\localhost\D$`): a file reached
    // through it must be read by the windows, not mapped. Administrative
    // shares are often off; unset, an unreachable share would skip and the
    // gate would still be green.
    ("RDEX_REQUIRE_ADMIN_SHARE", "1"),
    // The dumper folder door's corpus tests — task ARCH-AUDIT-2a2 (the
    // owner's O5). `rdex/tests/dump_folder_corpus.rs`, `dump_folder_parity.rs`,
    // `dump_folder_open_cost.rs` and the real rows of
    // `dump_folder_states_test.rs` read the owner's read-only vex0r folders,
    // as does the off-line, `#[ignore]`d `x86_dump_headroom.rs` (task
    // X86-TAILS), a local corpus outside git (`RDEX_DUMP_FOLDER_CORPUS`), and the
    // records made from them (`RDEX_DUMP_FOLDER_RECORDS`: the taxonomy and
    // VectRE's recorded vectors of 182338d7). The pre-flight refuses a host
    // without them by name (`XTASK_DUMP_FOLDER_CORPUS` is its seam); unset,
    // a host without the corpus would skip every comparison and the gate
    // would still be green.
    ("RDEX_REQUIRE_DUMP_FOLDER_CORPUS", "1"),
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
    // `rdex/tests/import_terminator_host_oracle.rs`'s gate — task R38.2
    // (VectRE request R38.2, IMPORT-TERMINATOR-HOSTORACLE). Its references
    // are this host's loader, binding fixture DLLs whose import chain has a
    // descriptor with no name or no FirstThunk, and the OS's delay-load
    // resolver (`ResolveDelayLoadedAPI`, `ResolveDelayLoadsFromDll`) over
    // the same shapes in a delay-load directory, each case in a child
    // process built from `rdex/tests/win32_fixture/imports32.rs` for both
    // widths (fix round 1: PE32 images in an i686 WoW64 child). Windows
    // x86-64 with the `i686-pc-windows-msvc` target only; unset elsewhere, or
    // on a host that cannot build either child, every case of that width
    // would skip and the gate would still be green.
    ("RDEX_REQUIRE_IMPORT_TERMINATOR_ORACLE", "1"),
    // `rdex/tests/guest_limits_host_oracle.rs`'s gate — wave 6, task H2-CD
    // (guest resource budgets). Its references are this host's own
    // vectored-handler list under a dispatch, its process handle table
    // filled to the limit, and its ETW registration pool, each measured in a
    // child process of the test binary. Windows x86-64 only; unset elsewhere
    // every host probe would skip and the gate would still be green.
    ("RDEX_REQUIRE_GUEST_LIMITS_ORACLE", "1"),
    // `rdex/tests/heap_host_oracle.rs`'s gate — task K1 (the heaps of a
    // dump). Its reference is a witness process's own `HeapWalk`, x64 and
    // WOW64 x86, compiled at test time by the host's `cl.exe` and dumped by
    // a second process of its width. Windows x86-64 with MSVC only; unset
    // elsewhere both legs would skip and the gate would still be green.
    ("RDEX_REQUIRE_HEAP_ORACLE", "1"),
    // `rdex/tests/pe_resource_facts_host_oracle.rs`'s gate — task R40. Its
    // references are this host's resource loader (`EnumResourceLanguagesExW`
    // over every image of System32 and SysWOW64) and its version API
    // (`GetFileVersionInfoW` / `VerQueryValueW`). Windows x86-64 only; unset
    // elsewhere every comparison would skip and the gate would still be
    // green.
    ("RDEX_REQUIRE_RESOURCE_FACTS_ORACLE", "1"),
    // `rdex/tests/frame_facts_host_oracle.rs`'s gate — task FACADE4. Its
    // references are this host's `RtlVirtualUnwind` over System32 modules
    // loaded into the test process, and `seh.c` built by this host's
    // `cl.exe` for the `/GS` witness. Windows x86-64 with MSVC only; unset
    // elsewhere every comparison would skip and the gate would still be
    // green.
    ("RDEX_REQUIRE_FRAME_FACTS_ORACLE", "1"),
    // `rdex/tests/mapped_sections_host_oracle.rs`'s gate — task FACADE4. Its
    // reference is this host's memory manager mapping System32 and SysWOW64
    // DLLs as images (`LOAD_LIBRARY_AS_IMAGE_RESOURCE`). Windows x86-64 only;
    // unset elsewhere every comparison would skip and the gate would still
    // be green.
    ("RDEX_REQUIRE_MAPPED_SECTIONS_ORACLE", "1"),
    // `rdex/tests/crt_helpers_oracle.rs`'s gate — task R22, slice S0a. Its
    // references are the PDBs of the System32, SysWOW64 and kernel images the
    // pre-flight already checks, ntdll's export tables, and C fixtures built
    // by this host's `cl.exe` at both widths. Windows x86-64 with MSVC and the
    // symbol store only; unset elsewhere every comparison would skip and the
    // gate would still be green.
    ("RDEX_REQUIRE_CRT_HELPERS_ORACLE", "1"),
    // `rdex/tests/x86_optout_sets.rs`'s host half — task X86-RECALL C1d. Its
    // references are five of this host's SysWOW64 DLLs, each compared only
    // while it is the file the FACTS 29 record names (its SHA-256). A host
    // without them, or after a Windows update, skips them by name; unset,
    // the opt-out would be held to the seven in-tree images alone and the
    // gate would still be green. The pre-flight checks the five digests
    // first and refuses a host that moved them at `[1/N]` (C1d2,
    // `gate/x86_optout_host.rs`).
    ("RDEX_REQUIRE_X86_OPTOUT_HOST", "1"),
    // `rdex/tests/x86_counted_bytes.rs`'s host inputs — adversarial review
    // Low 4. Four SysWOW64 DLLs are held to the allocator beside the
    // in-tree images; an absent one was skipped silently, so unset the
    // retained-bytes comparison would shrink to the in-tree and synthetic
    // inputs and the gate would still be green.
    ("RDEX_REQUIRE_X86_COUNTED_BYTES_HOST", "1"),
    // R21 known-truth probe fixture, built and executed at both widths.
    ("RDEX_REQUIRE_PROBE_ORACLE", "1"),
    // R21 S7: system L-scratch / Stop / R22 reach floor, cap and frame checks.
    ("RDEX_REQUIRE_PROBE_REACH", "1"),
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
    // `rdex/tests/rich_toolchain_host_oracle.rs` — task R-RICH. Every MSVC
    // toolset installed beside the one `cc` finds builds a C, C++, MASM,
    // resource and import-library input at both widths, and the Rich
    // passport (tool kinds, the exact toolset of each build, the linker) is
    // held to the tools' own banners; clang-cl with `link.exe` and
    // `lld-link` is held to the measured facts. A host without MSVC or the
    // pinned clang-cl skips it, so unset the passport's table would be held
    // to the unit tests' synthetic entries alone and the gate would still be
    // green.
    ("RDEX_REQUIRE_TOOLCHAIN_ORACLE", "1"),
    ("REMU64_REQUIRE_MODE32", "1"),
    ("REMU64_REQUIRE_SSE3", "1"),
    ("REMU64_REQUIRE_SSE41", "1"),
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
    ("REMU64_REQUIRE_MOVBE", "1"),
    ("REMU64_REQUIRE_F16C", "1"),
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
