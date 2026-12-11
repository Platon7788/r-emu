# remu64 / rdex — integration handoff

**Start with the [tested embedding guide](EMBEDDING.md)** for the current
dependency, feature and guest-mode matrix, call/return examples, error handling
and acceptance commands. This longer document also contains historical results
from several revisions. Dated counts and performance observations describe the
named run, not necessarily the checkout you are using.
The [integration status](REMU64-INTEGRATION-STATUS.md) is a superseded record of
the changes validated up to 2026-12-02; the sections below are the current state.

## Security, 2026-12-03: opening a dump no longer reads your disk or the network

Before this change, opening a hostile minidump could make Windows contact a network share named in the
dump and offer it the user's NTLM credentials. No guest code had to run. Update before opening untrusted
dumps.

- **breaking:** `DiskImageOptions::new()` and `default()` look nowhere. `DiskImageOptions::searching()` is
  the old default (the recorded path, then `_NT_SYMBOL_PATH`). `recorded_path(true)`, `nt_symbol_path(true)`
  and `store(dir)` switch on the parts one by one.
- **breaking:** a `MinidumpLoader`'s readers (call stacks, `crash_summary`, `data_map_of_dump_module`,
  `census_of_dump`) work from the captured bytes only. `MinidumpLoader::with_disk_images(options)` lets them
  look for the modules' files. Without it a `MiniDumpNormal` dump's stacks end where the captured bytes do,
  and a module's answer is `DiskImageOutcome::NotAsked`.
- `memory_with_disk_images` and `module_image_from_disk` still search: calling them asks for it.
- A snapshot view over `OriginSet::CURRENT` never looks for a module's file.
- A recorded module path or PDB path that leads off this machine (a share, a device) is refused. A drive
  letter mapped to a network share is still opened after opting in; the user mapped it.
- A dump folder that holds a link at any depth is refused whole (`DumpFolderRefusal::LinkInside`, `PE0280`)
  before anything in it is read: the link may lead to another machine.

## Heap walk: delayed frees, 2026-12-04

An NT LFH block waiting on its subsegment's delay-free list is now `Free`. Before, one such block refused
its whole subsegment (`PE0148`) and the subsegment's other blocks were missing. No API change.

## Emulate call (R34), 2026-12-03: `rdex::emulate`

Feature `emulate`, off by default. "Run this function on these inputs and show what happened"; the
[embedding guide](EMBEDDING.md#run-one-function-and-see-what-it-did) has the contract and an example.

- `EmulationEnvironment::new(&process, &image, &options)`, then `env.call(&Call::new(entry, abi)…, &options)`.
- Your changes 1-4 are in: freed contents, results for every ending, starting registers, `st0: Option`.
- A cancel is `Err(ProbeRefusal::Cancelled)`, never a partial answer.
- The API layer's copies and fills are listed as written. Its other writes are listed where they changed a byte,
  so a structure it fills may appear as several short ranges.
- `lstrlenA`, `lstrlenW`, `GetModuleFileNameA` and `GetModuleFileNameW` are modelled now, in the probe too. The last
  two always answer `C:\` and the module's file name.
- A cancel ends a run within 6 ms: the worst of 44 cancels in a loop, a `rep movsb` and `memcpy` calls at both
  widths, release build, 2026-12-04 (`emulate_call_stops_within_100_ms`).

## Run this function: your three requests, 2026-12-04

- **`rdex::facts` (FACTS 32)** has `PeProcess` and, under the feature `emulate`, everything in `rdex::emulate`, by its
  own name. The answer of `EmulationEnvironment::origin` is now `TracedOrigin`: the old name `Origin` was taken.
- **`PeProcess::from_image(name, image)`** takes an image that is already open, loaded leniently too.
  `PeImage::patch(va, bytes)` writes a user's patch into it first; clone the image if the open one must stay as it is.
  A patch changes bytes only: sections, directories and the entry point stay as they were loaded. Whole pages the file
  never had are not mapped, so a run that reaches one ends there instead of executing zeros, and a patch into such
  bytes is refused.
- **`Arg::float` and `Arg::double`** go where the ABI puts them, at both widths. A `double` at x86 is one
  `Arg::double`, not two `Int`s: in `fastcall` and `thiscall` those would take ECX and EDX.

## Run a whole program: the simulated world, 2026-12-04

`Call::world(World::default())` gives a run a machine around it: a command line, an environment, the system's modules,
standard handles that are pipes, and a way to end. Without one nothing changes: the run stops at such an API and names
it.

- **A program linked with its own C runtime (`/MT`) runs from its entry point to its end.** Call
  `process.entry_point()` with no arguments, `Win64` or `Stdcall`. What it printed is in `Emulated::output` and
  `Emulated::errors`; the ending is `ProbeEnding::Exited { code }`.
- **A program that uses the C runtime's DLLs (`/MD`) needs their files**, of its own width: `ucrtbase.dll` and
  `vcruntime140.dll`, and for C++ `vcruntime140_1.dll` (x64) and `msvcp140.dll`. Give each with
  `World::with_library(name, file)`; the ones of the user's Windows will do.
- **What rests on the world is marked**: `CallModel::World` on each such call. What a program reads straight from its
  PEB (the process parameters) is not a call and is not marked.
- **The values are fixed.** The user is `User`, the machine `DESKTOP`, the program is `C:\<its file name>` without
  arguments. Nothing is read from this machine.
- **It has files**: a drive `C:` in memory, with the folders of a new machine and the files you add with
  `World::default().with_file(r"C:\data\in.txt", bytes)`. Nothing is read from or written to
  this machine's disk. Errors, sharing and search patterns are those of Windows on NTFS.
- **`Emulated::files` lists every path the program named**, also the ones that were not there: whether it existed before,
  whether it exists now, and what is in it if the program wrote it.
- **Not modelled, and named when a program asks**: other streams of a file, devices, network shares and letters beyond ASCII in the narrow (`...A`) functions.
- **Local time is UTC.** The clock starts on 2020-01-01, as in every run.
- **It has a registry** in memory, with a few keys every machine has and the values you add with `with_registry_text`
  and `with_registry_value`. `Emulated::registry` lists every key and value the program named: whether it existed before,
  whether it exists now, and what the program set. A 32-bit program sees the same keys as a 64-bit one.
- **Libraries run their own code** when you give them with `with_library(name, file)`. They start before the program, as on
  Windows. Their calls and instructions are in the result's lists too; `Emulated::libraries` says where each one was, to tell them apart.
- **It has a network of the servers you give**: `with_server("example.com:80", bytes)` for all it sends, or
  `with_server("example.com:80/page", bytes)` for a page. Nothing is sent from this machine. `Emulated::connections`
  lists whom the program asked for, also those that were not there, and what it sent.
- **`GetProcAddress` gives an address for every name**, so a program that looks for a function to see where it runs
  always finds it. With `with_system_library` (below) it knows the real names of that library.

### Programs that look for functions themselves (FACTS 39)

Packed programs and shellcode walk the loader's lists from the PEB and read the export tables, often by the hash of a
name. Give the world the user's own `ntdll.dll`, `kernel32.dll` and `KernelBase.dll`, of the program's width
(`System32` for x64, `SysWOW64` for x86): `World::with_system_library(name, file)`. The program finds them in memory as
on Windows, and their code does not run: rdex answers the calls by name, and a function it does not know ends the run
with its name, however the program found it. System calls that an x64 program makes itself are answered too, by the
numbers in that `ntdll.dll`. Without these files, reading the lists ends the run by name.

## Start from a saved state, 2026-12-04 (FACTS 37)

`let state = env.save()` keeps what the last run left; then `Call::after(state)` calls a function in that state, as often
as you like and always from the same one. One initialiser and thousands of calls of a decryptor cost one world. The
state belongs to its `EmulationEnvironment`; `env.forget(state)` drops it. `call.resume(state)` goes on with a run that
stopped at its step limit.

What it costs (release build, 2026-12-05, x64, short functions): 0.2 to 0.4 ms a call; with the C runtime and Windows' own
libraries in the world 0.6 to 0.8 ms a call, and 32 ms once to load them.

## Answer for an unknown function, stop at an address, 2026-12-04

- A run that stopped at a function rdex does not know (`ProbeEnding::StoppedAtUnmodelledImport`) can go on:
  `let state = env.save()`, then `call.resume(state).answer(value, arguments)`. `value` is what the function returned;
  `arguments` is how many it takes from the stack, which matters in 32-bit code only. What it would have written can be
  given with `Call::write`. A user can so get past any function without waiting for rdex.
- `Call::until(va)` stops before the instruction at `va` (`ProbeEnding::ReachedAddress { at }`): a breakpoint. `save` and
  `resume` go on from there.

## Programs with windows, 2026-12-05

In a world, programs can register classes, make windows and run their message loop: `CreateWindowEx`, `GetMessage`,
`DispatchMessage`, `SendMessage`, `SetTimer`, `EnumWindows` and what belongs to them. A window's procedure runs as any
other code: it can wait for threads, a run can stop in it, and states saved there go on.

- Nothing is drawn and nobody uses the machine: there is no `WM_PAINT`, and nobody types or moves the mouse. A loop
  that waits for a message which nothing will send ends the run by name.
- Since 2026-12-05 (`64a9ef32`) a world has a keyboard, an American one on which nobody types:
  `GetKeyboardState`, `GetKeyboardLayout`, `ToUnicode(Ex)`, `ToAscii(Ex)` and `MapVirtualKey(Ex)` answer. A program can
  install hooks (`SetWindowsHookEx`), register for raw input (`RegisterRawInputDevices`; there is never any) and send
  input with `SendInput`, `keybd_event` and `mouse_event`. Input it sends to a window of its own, or that a keyboard or
  mouse hook would have to see, ends the run by name: hook procedures are not called.
- Windows' own controls (`BUTTON`, `EDIT` ...), dialogs and drawing (`gdi32`) end the run by name.

## The clipboard, 2026-12-05

`World::with_clipboard` puts a text on the clipboard. `Emulated::clipboard` is the text that the program left there, or
`None` when it changed nothing.

## Programs that install services, 2026-12-05

A service that the program installs is in `Emulated::registry`, under `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services`
(`ImagePath`, `Start` ...), and one that it starts is in `Emulated::processes`. The program itself was not started as a
service: `StartServiceCtrlDispatcher` says so. To run its service function, call that function.

## What a program does to other processes, 2026-12-04 (FACTS 40)

Malware often puts its real code into another process. In a world, `Emulated::processes` now says what was written to each
process the program started (or opened: `explorer.exe`, `ran_before`), and which code it was to run there:
`WorldProcess::written` (address and bytes: a whole PE file, if one was put there) and `threads` (address, argument, and the
name of a function of Windows: `LoadLibraryA` with the address of a path loads that library). None of it runs. To analyse a
written PE file, load its bytes as any other.

Memory that both processes have (`NtCreateSection`, `NtMapViewOfSection`) is in `written` too, as it is when the run ends.

Give a program its own file too, if it may read itself or start itself: `World::with_file(r"C:\<its name>", bytes)`.

## Unpack a program, 2026-12-04 (FACTS 39)

1. Run it from its entry point with `Call::until_written_code()`. It stops before the first instruction it wrote itself:
   `ProbeEnding::WrittenCode { at }`, the unpacked program's entry point as a rule.
2. If it stops at its step limit, `save`, `resume` and go on: what was written before counts.
3. `let state = env.save()`, then `env.program_file(state, at, &options)`: a PE file with its imports, to analyse like
   any other. `unresolved` lists pointers whose library is not known.
4. If `at` is only the next layer of a packer, `resume(state)` with `until_written_code()` stops at the one after it.

Checked with programs we packed ourselves; the files it writes run on Windows as the originals do. Not handled: calls
that a packer rewrote so that they do not go through an import's pointer.

Fixed with it, for every run:

- In a 32-bit program, critical sections, slim locks, `InitializeSListHead`, `GetModuleHandleEx`, `GetSystemInfo` and
  `VirtualQuery` wrote structures of the 64-bit size, over the data behind them.
- A value a function stored into its PEB could not be read back.
- `EmulationEnvironment::origin` gave one answer for each byte in the image; neighbours with one writer are now one.
- **`UnmappedAccess::kind` is `Write` for an instruction that changes memory in place** (`add [mem], eax`), as Windows
  reports it. It was `Read`.
- New without a world: `FileTimeToSystemTime`, `SystemTimeToFileTime`, `CompareFileTime`, `GetSystemTime`, `GetStringTypeW`, `LCMapStringW`, `LCMapStringEx`, `IsValidCodePage`, `AreFileApisANSI`,
  `FlsGetValue2`.

## Text and string APIs, 2026-12-04

A run no longer stops on these:

- `MultiByteToWideChar`, `WideCharToMultiByte`, `GetACP`, `GetOEMCP`, `GetCPInfo`. The emulated machine is English
  Windows: `CP_ACP` is 1252 and `CP_OEMCP` is 437, whatever the host is set to. 437, 866, 1251, 1252 and UTF-8 are
  modelled. Another code page ends the run with an error that names it.
- `strcpy`, `strcat`, `strncpy`, `strncat`, `strnlen`, their `wcs` and `_s` forms, `lstrcpy`, `lstrcat`, `lstrcpyn`,
  `toupper`, `tolower`.
- `EncodePointer`, `DecodePointer`.

### Tracing, 2026-12-04

- `Emulated::executed`: the address of every instruction that ran, and how often. Always filled.
- `env.origin(&call, place, before, &options)`: the last instruction that wrote a register or each byte of a range,
  as of the end of the run or of a step. The answer has that instruction's register inputs and memory accesses; ask
  for the origin of one of them with `Some(record.step)` to walk back. A question runs the call at most twice.
- `env.trace(&call, &Trace::of(range).skip(n).max(m), &options)`: full records of the steps at those addresses.
- A step number means the same in every run of the same `Call`. `Traced::cut` and `StepRecord::accesses_cut` count what
  a limit left out.
- An API call is one step without a record: `ApiCalled::step` is its number, and `OriginWriter::Api` names it. A byte
  that it wrote over with the same value may keep its earlier writer.
- For an instruction that raised an exception, or that the run ended in, `completed` is `false`.

## FACTS 30 status (2026-11-10): published; the held-out judgement of x86 discovery FAILED — read before relying on x86 starts

FACTS 30 is published at the owner's decision, before its x86 discovery passed the held-out run (S4). The API is what the rows below say; the S4 result changes no signature, no type and no default, and the fix that follows is a change of decisions inside `FunctionMap`, not of the API.

- **What S4 measured** (protocol r9, held-out set 2: 123 MSVC 14.44/14.51/14.52 and clang-cl 22 user-mode PE32 console EXEs, built and frozen before tuning, judged once on 2026-11-10): pooled discovered-start precision 0.99223 (148,326 discovered, 1,153 false); pooled recall 0.83547 against main's 0.10032; every candidate image recalls at least what main does; relocation mechanism, memory and determinism pass.
- **What failed.** (1) Per-image precision (H2) on two images, both clang-cl 22 with `/INCREMENTAL` (duktape C and C++): 421 false of about 1,750 discovered on each, P 0.76. (2) The class band (H3b) on the pools those images sit in: toolset clang-cl 22 (P 0.972) and variant incremental (P 0.976), against 0.98. (3) Time (H9): whole-pass 4.254x main against 4x, on a host that was not quiet; per-image and summed time rules pass.
- **Where the false starts are.** By rule: relocated pointer 848 false of 4,492 (P 0.811); direct call 301 of 126,673; jump-thunk target 4 of 15,906. 842 of the 1,153 sit in the two clang-cl `/INCREMENTAL` images.
- **What to do in VectRE now.** Treat x86 discovered starts whose only evidence is a relocated pointer as lower-confidence on clang-cl `/INCREMENTAL` PE32 images, or build such a module's map with `without_x86_discovery()`. Everything else (MSVC builds, every non-incremental clang-cl variant) passed per image.
- **What happens next.** The cause is found and fixed on non-held-out clang-cl `/INCREMENTAL` builds only, then judged once on a fresh held-out set (set 3) with the same thresholds. The fix lands as a later facts version; it moves decisions and fingerprints, not the API. Until it passes, no held-out precision claim is made for clang-cl `/INCREMENTAL`.

## 0. The contract VectRE already relies on (unchanged)

`PeImage::load` / `PeImage::load_at`, `PeInspect`, `read_pe_imports`, `ImportName`,
`MinidumpLoader::{load, get_architecture, list_modules, get_dump}`,
`MinidumpMemory::new` + `.regions()`, `process_trait::{ProcessArchitecture, ProcessTrait}`,
`remu64::{Engine, Register, Permission, EngineMode, Flags}`, `remu64::memory::*`.
Every removal in remu64/rdex carries a `breaking:` line naming a grep of VectRE;
none of the above has moved, with one re-type made at VectRE's own request:
`ProcessTrait::find_module_for_address` returns `ModuleHit { name, base, offset }`
instead of the `(name, base, u64)` tuple (wave 5 T7, your item 5; `breaking:` in
the commit) — see §1.1.

**One re-type, decided by the owner today:**
`rdex::process_trait::VmMemory` is now `Arc<dyn MemoryTrait + Send + Sync + 'static>`
(was `Rc`). VectRE does not call `create_memory`, so nothing to change — but see §3.

**Declared breaks since the owner's ruling of 2026-09-21** (a break is allowed
when the correct design needs it; each moves `rdex/semver-baseline.rev` with a
`breaking:` line and gets a row here).

A row here may also record a change `cargo semver-checks` **cannot** see: same
signatures, different answer. Those move no baseline and owe no `breaking:`
line — the last cell says which kind a row is, because a consumer reading this
table wants both kinds and the tool only finds one of them.

| old | new | why | what VectRE changes |
|---|---|---|---|
| `FunctionExtent::Pdata { ranges: Vec<(u64, u64)> }`, a copy of the unit's ranges in every `JumpSite::function` | `FunctionExtent::Pdata { ranges: ExtentRanges }`: immutable, one allocation shared by every site of the unit, with a sorted membership index, so `FunctionExtent::contains` is logarithmic; build with `vec.into()`; read with `as_slice()`, iteration, `len()` or indexing (it derefs to `&[(u64, u64)]`); `Debug`, equality and the serde wire form preserve the old `Vec` values; hashing uses a cached value digest (task PT-EXTENT-MEMORY, FACTS 30) | a function of R chained fragments with S dispatch sites held S × R ranges in the answer and scanned all R per entry checked: 10.3 MB for a 4 KB input against a 5.7 MB bound (`sxr-1-r512`, now 1.93 MB). Every table, diagnostic and serialized value is unchanged, pinned by 184 pre-sharing output digests (120 preserved and 64 added from the old implementation). The semver baseline is `7b5485bb57f66f2ece41f6f3f3b6f00c8a21f4c2` under §5. A deserialized table does not share: each site gets its own copy, as before | nothing (grep 2026-11-03 of VectRE crates/ at 05322590: no `FunctionExtent`, `JumpSite` or `ExtentRanges`; `seeds.rs` never reads a `JumpTable`'s sites). Code that builds `Pdata` writes `ranges: v.into()`; `ExtentRanges` on the left compares directly with an unsized slice or `Vec` on the right; code that mutated it builds a new value. API verdicts in the gate shape (`rdex --features oracle` and `remu64`): this change against `7b5485bb` requires no semver update (the tool does not see this field re-type); `7b5485bb` against published `2b477cdd` requires no update, and against `28b6c709` only the declared, published `NameSource` rename is reported for rdex (`remu64` requires no update). The field re-type is declared regardless. |
| State-capture containers were unreachable; a forced V2 key collides when container offsets differ | **FACTS 30 (published 2026-11-10), task DUMP-FOLDER-M64:** schema-2 Memory64 pieces, offset-aware identity through `key()`, and findings on refusals. File-layout-only folders and schema-1 Memory64 refuse `UnsupportedCapture`; an empty usable plan with declared sources names its exclusion rather than `NothingCaptured`. | Container offsets, holes and protections decide which captured bytes an address serves. | Replace the named `key_with(V2, ..)` call in `vect-image/src/snapshot/keys.rs` with `key()`. Keep stored V2 keys: ordinary folders still select V2 unchanged. Never switch every folder to `key_with(V3)`: its prefix and zero placement count change ordinary digests. These newly opening Memory64 folders answer `NoLegacyKey` for V1 and need no migrate-on-miss: they never opened under the legacy plan. |
| `RunError` exhaustively matched; `WinEnvState` built by a literal | `RunError::NoModel(NoModel)` and non_exhaustive `RunError`; non_exhaustive `WinEnvState` with dispatcher-owned private state (R21, FACTS 29) | A missing model is a typed refusal; run records belong to the environment. The semver baseline is `28b6c709` under §5. | Add a wildcard arm when matching RunError; use WindowsEnvironment construction/accessors for state. Read-only grep on 2026-10-24 found no RunError/WinEnvState uses in VectRE's Rust source, so no existing exhaustive match or struct literal needs migration. |
| `rdex::symbolizer::SymbolInfo { name, module }`, constructible with a struct literal | `SymbolInfo { name, module, source: SymbolSource, aliases: Vec<String> }`, `#[non_exhaustive]`, built with `SymbolInfo::new(name, module, source)` (+ `.with_aliases(..)`); `SymbolSource::{Pdb, Image(NameSource), Module}` (wave 6 task 11, final shape after its fix round 1) | the symbolizer now names addresses from the image's own tables (`sub_<VA>`, an export, a vtable slot) as well as from a PDB, and a name this crate assembled must never be mistaken for one a PDB recorded — the answer has to say which; every other name the image gives the same address (export aliases of a folded body: `NtClose`/`ZwClose`) is kept in `aliases` rather than dropped; `#[non_exhaustive]` so the next field is not a second break | nothing (grep 2026-09-22: VectRE neither constructs nor matches `SymbolInfo`; `vect-image/src/exports.rs` mentions `PeSymbolizer` in a comment only). Reading `resolved.symbol.name` is unchanged; read `resolved.symbol.source` to tell a recorded name from an assembled one |
| a faulting instruction always left `RIP` **past** itself, and a faulting `REP` string instruction left the count register at its entry value with the pointers advanced; a guest store that ran off the end of a mapping kept the part that fit | a faulting **repeated** string instruction (`REP`/`REPE`/`REPNE` on `MOVS`/`STOS`/`LODS`/`SCAS`/`CMPS`) leaves `RIP` **on** the instruction, the count at the iterations still to do, the pointers on the element that faulted, and — for `SCAS`/`CMPS` — the flags the instruction started with; a guest store that cannot finish commits **none** of itself (wave 6 task H2-R) | all four are what this host's own `CONTEXT` leaves at the fault, measured through the differential oracle's VEH net rather than read off the manual; the old state made a REP that a handler resumed re-run the wrong count, and made a straddling store leave bytes no processor would have written | nothing for a consumer that goes through `rdex` — `rdex/src/winapi/exceptions.rs:2424` already sets the guest context's `RIP` to the fault site it tracks from `on_code`, so what the guest sees is unchanged. A **direct `Engine`** consumer that read `RIP` after an `Err` to find the instruction *after* the faulting one must now use the `on_code` address for a repeated string instruction; every other instruction is as it was. `cargo semver-checks` cannot see this: no signature, variant or visibility moved, so no `breaking:` line and no baseline move is owed |
| a repeated string instruction at address size 32 that faulted on its **first** element, or whose count was already zero, left bits 63:32 of `RCX`/`RSI`/`RDI` at whatever they held on entry | it leaves the zero-extension the hardware has already written back: `ECX` on every form, plus the pointers `MOVS` and `STOS` write back (`LODS`/`SCAS`/`CMPS` leave theirs alone) (wave 6 task H2R2) | the same rule as the row above, one fault point earlier: measured against this host's own `CONTEXT` through the differential oracle's VEH net, at a first-iteration fault and at a zero count. The old matrix could not fail here because no row ever faulted on element one | nothing. A 32-bit guest cannot observe the halves at all, so no `rdex` path moves; a **direct** `Engine` consumer that seeded a 64-bit value into those registers and ran a `0x67` `REP` now sees the halves cleared. `cargo semver-checks` cannot see this: no signature, variant or visibility moved, so no `breaking:` line and no baseline move is owed |
| `remu64::EmulatorError` without far-transfer variants; a far `JMP`/`CALL`/`RETF` to any selector recorded CS and ran on in the old width | `EmulatorError::FarTransferChangesCodeWidth { .. }` and `EmulatorError::FarReturnToOuterPrivilege { .. }`; the enum is not `#[non_exhaustive]`; a selector the engine's code-segment model does not name is refused unless it is the current CS (`Engine::set_code_segment_width`) (wave 6 task FAR) | a transfer that would change the code width was a silently wrong answer; a named refusal replaces it until the width switch itself is implemented (step 2, queued with H2) | nothing (grep 2026-09-22: VectRE neither matches `EmulatorError` exhaustively nor builds an engine that far-transfers); an engine built by hand that far-jumps to an invented selector names it with `set_code_segment_width(sel, engine.mode())` — see §1.5 |
| `rdex::function_map::Evidence::ExceptionHandler` | `Evidence::Seed(EntryKind::ExceptionHandler)` — the new `rdex::pe_seeds::EntryKind::ExceptionHandler` (wave 6 task 11b) | the language handler an `UNWIND_INFO` names became a seed kind of its own (your `read_pe_seh_targets` request, §1.4), and the map's private word for the same fact would have been a second spelling of one thing | nothing (grep 2026-09-22: VectRE does not use `rdex::function_map`). A match on `Evidence` spells the handler `Evidence::Seed(EntryKind::ExceptionHandler)` |
| `rdex::function_map::Function::start` was always the `.pdata` `BeginAddress` of an x64 function, equal to `extent.start` | where `BeginAddress` opens a run of `int3` alignment filler (the run ends on a 16-byte boundary more aligned than `BeginAddress`), `start` is the first byte after the run and `extent` stays the table's `Begin..End`, so `start` may sit **above** `extent.start` (655 functions on Chromium x64, 4 bytes each); the bytes to decode are `start..extent.end`, and `Evidence::Pdata { begin, end }` keeps the table's numbers. The symbolizer answers an address in those filler bytes as `<function>$filler_<VA>` with the offset from the filler's first byte, never as the function's `+0`. An entry that is `int3` and `nop`s end to end holds no code and is **not listed**, so its range belongs to no function in the map although the host's `RtlLookupFunctionEntry` still answers it (3 entries on Chromium x64). A table naming a moved entry's old `BeginAddress` is joined to the moved function, not listed, and a name it gives there (an export's) is a name of that function, ranked as at the start (`PE0116`). `ntdll` x64's `DbgBreakPoint` family (`int3; ret`) is untouched (wave 6 task PAD, 2026-09-23) | a function that begins in the filler is not a function start: a consumer disassembled `int3` there, and the call walk never entered those bodies | same signatures, different answer (no baseline move, no `breaking:` line). Disassemble from `start`, not from `extent.start`; do not assume `extent.start == start`; expect a `.pdata` range the map lists no function for |
| — (neither existed before wave 6 task PAD) | **additive, 2026-09-23, wave 6 task PAD** — `rdex::diagnostics::PDATA_BEGIN_IN_FILLER: &str = "PE0116"` (`rdex/src/diagnostics.rs:671`) and `rdex::limits::MAX_PDATA_FILLER_RUN: u32 = 64` (`rdex/src/limits.rs:884`) | the row above changes an answer under the same signatures; these two name the new note code and the ceiling on how far the `int3` run is read | nothing: additions only |
| `EmulatorError::FarTransferChangesCodeWidth { address, instruction, from_selector, to_selector, target, from_width, to_width }` and `FarReturnToOuterPrivilege { address, instruction, from_selector, to_selector, target }` — struct variants, fields inline | `FarTransferChangesCodeWidth(Box<remu64::FarTransferDetail>)` and `FarReturnToOuterPrivilege(Box<remu64::FarReturnDetail>)` — the same fields, `pub` on two new boxed structs (wave 6 task ERRSIZE) | those two payloads were the widest in the enum, so they set the size of every `Result` the engine returns: measured 48 bytes for `EmulatorError`, `Result<u64>` and `Result<()>` alike, against 32 before the variants existed. Boxed, all three measure **32** again, and all three are pinned with `const _: () = assert!(…)` in `remu64/src/error.rs`. Whether the 16 bytes cost anything on the per-instruction path is a bench question and is **not** claimed here | nothing (grep 2026-09-23: VectRE names `EmulatorError` nowhere in its sources). A `match` that named those fields reads them off the box instead — `Err(EmulatorError::FarTransferChangesCodeWidth(d)) => d.to_selector`; `Variant { .. }` patterns still compile, and the `Display` text is byte-for-byte what it was |
| `remu64::EmulatorError` had no way to say "the guest spent more than it was allowed", and remu64 had no budget vocabulary at all | `EmulatorError::BudgetExhausted { resource: BudgetResource, limit: u64, spent: u64 }` — a struct variant with its fields inline — plus `remu64::{Budget, BudgetResource, BudgetSpent}` from the new `remu64::budget` module; the enum is still **not** `#[non_exhaustive]` (wave 6 task H2-0) | a guest that loops forever, or that reserves address space until the host runs out, is running perfectly legal machine code: no existing variant described it, and an embedder that wants to bound a run needs a refusal that says *which* ceiling was reached rather than a string. The types land in one commit, ahead of the tasks that use them, so that H2's other lanes share one vocabulary and one declared break covers all of them. **Nothing constructs the variant yet** — `remu64/tests/budget_types_test.rs` reads `remu64/src` and `rdex/src` and fails if anything does — so no run behaves differently than it did before. The three sizes are unchanged: `EmulatorError`, `Result<u64>` and `Result<()>` measured 32 bytes either side of the variant on the same host, because a `(BudgetResource, u64, u64)` payload is the 24 bytes the `String` variants already cost, so nothing needed boxing | nothing (grep 2026-09-23: VectRE names `EmulatorError` in no source file — `grep -rn "EmulatorError" --include=*.rs` over the VectRE source is empty, and a case-insensitive sweep of the tree outside `target/` is empty too). A `match` over `EmulatorError` that names every arm gains one it cannot reach today; that is the compile error this enum stays exhaustive to give you. Unrelated but worth knowing before a glob import: `vect-db`'s own `DiagnosticKind::BudgetExhausted` is a different enum in a different crate and does not collide |
| a 64-bit guest's stack was mapped at `0x7FFF_E000_0000..0x7FFF_F000_0000` unconditionally, so `FunctionExecutor::stack_base` was always `0x7FFF_F000_0000`, and a process holding memory there was refused with `Memory overlap with base` | the preferred band is `0x6FFF_F000_0000..0x7000_0000_0000` (`stack_base` `0x7000_0000_0000`), and `VMContext::new` moves it down past whatever the process has mapped there — so `stack_base` is the top of `executor.vm_context.layout.stack()` and is a function of the process, the same on every run; the 32-bit band (`0x7FE0_0000..0x7FF0_0000`) is placed the same way (wave 6 task BAND). Fix round 1: `WindowsEnvironment::from_process` places the stack the same way, so its `layout().stack()` is the executor's; the placement is public as `AddressSpaceLayout::with_stack_placed(process, is_mapped)` (with `with_stack(top, size)` for a stack of another size) and walks the process's captured ranges and modules byte-exact; `remu64-tui` places an **unset** `stack.base_address` through it (`remu64_tui::map_placed_stack`, under rdex's top, the header saying where when it moved) and maps an **explicit** one exactly there, refusing a collision with the dump by name with a computed free top to use instead (fix round 2; the search is public as `rdex::address_space::highest_free_top`) | the old band was inside the range Windows loads 64-bit DLLs into, chosen once per boot: after the reboot of 2026-09-23 `ntdll`, `kernel32`, `KernelBase` and `wintrust` were all in it, and every executor over a process or dump holding them was refused. Measured that day over the host's 255 readable processes: the old band held committed memory in 253, the new one held no region of any kind in any. The placement is the fix for the class — no fixed address is clear in every process | nothing (grep 2026-09-23: VectRE names `FunctionExecutor`, `stack_base`, `VMContext` and the old address in no source file — only its planning docs mention `FunctionExecutor`). A consumer that hard-coded `0x7FFF_F000_0000` reads `executor.stack_base` instead. `cargo semver-checks` cannot see this: no signature, variant or visibility moved, so no `breaking:` line and no baseline move is owed |
| `remu64_tui::StackConfig { base_address: u64, .. }`, whose `Default` was `0x7fff_f000_0000`; and none of the five items in the next column | **2026-09-23, wave 6 task BAND** — one **breaking** change to an item that already existed, and five **additive** items, all read from the source. Breaking: `remu64_tui::StackConfig::base_address` is now `Option<u64>` (was `u64`) and `StackConfig::default()` gives `None` (`remu64-tui/src/config.rs`, re-exported at `remu64-tui/src/lib.rs:28`): unset means the stack is placed by `rdex` under its preferred top, set means it is mapped exactly there and a collision is refused by name. Additive: `rdex::AddressSpaceLayout::with_stack_placed(self, process: &dyn rdex::ProcessTrait, is_mapped: impl Fn(u64) -> bool) -> anyhow::Result<Self>`; `rdex::AddressSpaceLayout::with_stack(self, top: u64, size: u64) -> anyhow::Result<Self>` (both `rdex/src/address_space.rs`); `rdex::address_space::highest_free_top(preferred_top: u64, size: u64, floor: u64, occupied: &[(u64, u64)], is_mapped: impl Fn(u64) -> bool) -> Option<u64>` (not re-exported at the crate root); `remu64_tui::map_placed_stack<M: remu64::memory::MemoryTrait>(engine: &mut remu64::Engine<remu64::CowMemory<M>>, process: &dyn rdex::ProcessTrait, preferred_top: u64, size: u64) -> anyhow::Result<u64>` (`remu64-tui/src/minidump_provider.rs`); `remu64_tui::StackConfig::preferred_top() -> u64` (`remu64-tui/src/config.rs:90`, rdex's x64 `stack_top()`, `0x0000_7000_0000_0000`) | the row above moved the stack and says what these are for; this row lists the signatures, because that row's last column ("no signature, variant or visibility moved") is about `rdex` and `remu64`, and `remu64-tui`'s `StackConfig` did change type | the five additive items need nothing. **`StackConfig::base_address` does**: a consumer that builds a `StackConfig` or reads `base_address` as a `u64` must wrap it in `Some(..)` for an explicit top or leave it `None` to have it placed; a TOML config that sets `stack.base_address` still parses. **No gate step sees this**: the `api` step checks only `API_PACKAGES` = `rdex`, `remu64`, not `remu64-tui`, and `rdex/semver-baseline.rev` did not move (`392c056` before and after) |
| `rdex` compiled `clap` (and its fourteen dependencies) in every configuration, although only the `rdex` binary (`src/main.rs`) and the `handler_trace` example use it | **additive, 2026-09-23, task DEPS** — a new cargo feature `cli = ["dep:clap"]` in `rdex/Cargo.toml`, **on by default**; `clap` is now `optional`, and the binary and that example carry `required-features = ["cli"]`. No Rust item moved | a library consumer paid for an argument parser it never ran: rdex's publishable shape (`--no-default-features --features serde`) goes from 87 external crates in its build graph to 72 (`cargo tree -e normal,build`, x86_64-pc-windows-msvc) | nothing. VectRE's `Cargo.toml:30` already says `rdex = { path = "../remu64/rdex", default-features = false }` (grep 2026-09-23), so it stops compiling clap with no change. A consumer that wants the `rdex` binary from a `default-features = false` dependency adds `features = ["cli"]`. `cargo semver-checks` sees a feature added, which is not a break |
| `rdex::MinidumpMemory::find_region` — a `BTreeMap` range search behind one `AtomicU64` last-hit hint in the view, loaded by every read and stored on every hint miss, so every reader of a shared `VmMemory` wrote one cache line | **2026-09-23, task R5 (VectRE R5)** — the same signatures; a sorted vector and one `partition_point` over the region starts (O(log n) by construction, at most 18 comparisons for 10^5 regions), behind a last-hit hint kept per thread. **Guaranteed, measured** (`rdex/benches/region_lookup.recorded`, three runs, host under load): 0 allocations per read; every read answers byte-for-byte and fault-for-fault as before (checked on 2 x 10^7 reads per region count before timing, and by unit tests on each edge). **Ratios, before/after in one interleaved run, spread over three runs, 10^5 regions, `CowMemory<VmMemory>` empty overlay:** random reads 8 threads 1.71..2.64x faster (1 thread 0.79..1.66x, no robust gain); sequential 1 thread 1.80..2.10x, 8 threads 7.8..11.6x. A populated overlay gains less (`CowMemory`'s own lookup dominates; not changed). **Not removed on your path when the overlay is populated:** `remu64::CowMemory::find_region` (`remu64/src/memory.rs:1466-1479`) still keeps one shared `AtomicU64` last-hit hint, loaded on every read whose page passes its Bloom check and stored on every overlay hit the hint missed, so threads reading one `CowMemory` with written pages still contend on that line. Recommended pattern: give each thread its own `cow.clone()` of the populated `CowMemory` — **not** `CowMemory::new(vm.clone())`, which starts with an empty overlay and loses every page already written. Since task COWSNAP (2026-09-24, item 46) that clone is **O(1)** whatever the overlay holds (`remu64/src/memory.rs:1438-1447`): the overlay's page map and every page are shared behind `Arc`s, and it gets a fresh hint of its own; the base is the shared, now contention-free `VmMemory`. Guaranteed by `remu64/tests/cow_clone_cost_test.rs`: a clone of 10,000 written pages allocates what a clone of 16 does and copies no page, and the first write after it copies exactly one page. Counted by the bench (`rdex/benches/cow_snapshot.recorded`), not a test: 0 allocations per clone at 0, 1,024 and 10,000 pages, against 10,912 allocations and 41.5 MB for a reconstruction of the old deep copy at 10,000. The clones are independent from then on — a write through one is never seen by another. Make each clone on the thread that uses it, not side by side in one `Vec`. See the COWSNAP row below for what per-thread clones measured. The per-thread slot is one per thread across **all** views: a thread alternating reads between two views (code fetch vs stack, say) overwrites it each time and pays the random-pattern cost — still correct; a second slot or trying `index + 1` on a miss is a possible follow-up, not done. Absolute ns: deferred to the idle-host re-take | nothing — additive in effect, no signature moved (not a `semver-checks` change) |
| `remu64::CowMemory`'s `Clone` deep-copied the overlay: every written page and the Bloom filter, ~4 MiB per clone at 1,024 written pages | **2026-09-24, task COWSNAP (item 46)** — the same signatures; `CowMemory::clone` is **O(1)**: the overlay's page map and every page are shared behind `Arc`s, and a page is copied only when a clone writes it (`Arc::make_mut`, `remu64/src/memory.rs:1438-1447` for `Clone`). **Guaranteed by a test** (`remu64/tests/cow_clone_cost_test.rs`, a per-thread counting allocator, runs in `cargo test`): a clone of an overlay of 10,000 written pages allocates exactly what a clone of 16 pages does, and copies no page; the first write after a clone copies exactly one page (plus pointers, bounded below a sixteenth of the overlay's bytes), and a second write to that page allocates nothing; reads through a clone allocate nothing. **Isolation, guaranteed by a test**: a write through one clone is never seen by another, checked against deep-copied models over random interleavings of accesses, mapping operations, clones, drops and `reset_to_base` (`remu64/tests/memory_model_test.rs`, with a floor on how many steps write to a page another clone shares). `reset_to_base` resets only the memory it is called on. **Counted by the bench, not a test** (`rdex/benches/cow_snapshot.recorded`, `CowMemory<VmMemory>` over a 10^4-region dump): a clone makes 0 allocations at 0, 1,024 and 10,000 written pages; the old clone, *reconstructed* there as a deep copy of the same regions (the old code cannot run in the same build), made 1,120 allocations / 4.2 MB at 1,024 pages and 10,912 / 41.5 MB at 10,000. The first write after a clone allocated 346,912 bytes at 10,000 pages (the shared page copied plus the map's pointers); at 1,024 pages its 43,520 bytes are a **base** page brought in (two page buffers, 8,192 bytes, as before COWSNAP) plus the map's pointers, not a copy of a shared page. **Per-thread clones are the recommended pattern** for reading one populated `CowMemory` from several threads: each clone has its own last-hit hint, so the threads stop writing one shared line. Make each clone on the thread that uses it (or put it in a 128-byte-aligned box) rather than packing clones into one `Vec`; a plain `Box` of a clone can still sit next to another one: neighbouring clones share a cache line at their boundary, and where hints are written often that costs (10^3 regions, random, 8 threads: 1.36..1.47x faster than one shared `CowMemory` with 128-byte-aligned clones, 1.22..1.34x with adjacent ones, all three runs). **Ratios** (same record, three runs, host not idle), one shared `CowMemory` over per-thread aligned clones at 8 threads: overlay holding half the regions, random 1.36..1.47x, sequential 0.98..1.16x; overlay holding 10%, random 1.00..1.04x, and sequential 0.84..1.00x, noisy at this load in both layouts and not explained. So the clones are free and safe, not a speed-up on every shape. Clone itself: 19..20 ns under load. **Per access, idle host:** the controller's idle-host A/B of 2026-09-25 (`cargo bench -p rdex --bench region_lookup`, its `shipped` column, base 850c158 against COWSNAP 9953990, three alternated runs each, fastest of three read, because the spread within one commit reached 45 % on some rows): on the contended populated path, 8 threads over a `cow 1024 pages` overlay, random reads 220.8 → 174.2 ns and sequential 81.4 → 64.2 ns (both −21 %); unchanged at 1 thread over that overlay, random (75.4 → 77.1 ns), and at 8 threads over an empty overlay, random (56.6 → 55.9 ns); the price is 1-thread sequential CoW reads, 7–10 % (about 1 ns a read) slower in all three pattern repeats (empty overlay 13.1–13.5 → 14.4–14.8 ns), and 8-thread sequential reads over an empty overlay, 5–9 % slower. **Changed answer, same signature:** a `read`, `write` or `write_code` through a `CowMemory` whose end passes `u64::MAX` now answers `EmulatorError::InvalidArgument` (the range error `map`/`unmap`/`protect` already gave), where it used to panic in a debug build and wrap in a release one; the engine passes a guest access through unchanged, so a guest access at the top of the address space sees it too | nothing — no signature moved (not a `semver-checks` change). If you worked around the old cost (cloning once and sharing a `&CowMemory` across threads), a clone per thread is now the better shape |
| — (none of these existed; a dump's module had no import reader but `rebuild_imports_from_memory`, which answers by address) | **additive, 2026-09-23, task R2 (your request R2); fix round 1 2026-09-24** — all in `rdex/src/pe_imports.rs`, all re-exported at the crate root. Memory: `read_pe_imports_from_memory(memory: &dyn remu64::memory::MemoryTrait, base: u64) -> anyhow::Result<Vec<PeImport>>` (`:641`); `read_pe_imports_from_memory_typed(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<PeImport>, PeImportsError>` (`:646`); `read_pe_imports_from_memory_with_notes(memory: &dyn MemoryTrait, base: u64) -> anyhow::Result<(Vec<PeImport>, Vec<ImportNote>)>` (`:655`); `read_pe_imports_from_memory_with_notes_typed(memory: &dyn MemoryTrait, base: u64) -> Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError>` (`:663`); `read_pe_delay_imports_from_memory(memory: &dyn MemoryTrait, base: u64) -> anyhow::Result<Vec<PeImport>>` (`:709`); `read_pe_delay_imports_from_memory_typed(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<PeImport>, PeImportsError>` (`:717`). File: `read_pe_imports_typed(image: &PeImage) -> Result<Vec<PeImport>, PeImportsError>` (`:456`); `read_pe_imports_with_notes(image: &PeImage) -> anyhow::Result<(Vec<PeImport>, Vec<ImportNote>)>` (`:465`); `read_pe_imports_with_notes_typed(image: &PeImage) -> Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError>` (`:470`); `read_pe_imports_with_diagnostics(image: &PeImage) -> Result<(Vec<PeImport>, rdex::Diagnostics), PeImportsError>` (`:484`); `read_pe_delay_imports_typed(image: &PeImage) -> Result<Vec<PeImport>, PeImportsError>` (`:570`); `read_pe_delay_imports_with_diagnostics(image: &PeImage) -> Result<(Vec<PeImport>, rdex::Diagnostics), PeImportsError>` (`:578`). Types: `enum PeImportsError` (`:1271`, `#[non_exhaustive]`, `Display` + `Error`: `Headers`, `OutsideImage`, `ChainUnterminated`, `Unreadable`, `StringUnterminated`, `NameTooLong`, `EmptyImportName`, `ThunkNotAnRva`, `BoundWithoutLookupTable`, `NullFirstThunk`, `SlotOutsideImage`, `SlotOutsideIatDirectory`, `TooManyDescriptors`, `TooManySlots`, `DelayNotRvaBased`, `DelayDescriptorIncomplete`); `enum ImportNote` (`:1610`, `#[non_exhaustive]`, `Display`: `NoNameTable { library: String, descriptor: usize, first_thunk: u32, slots: u32, slot_width: u32 }`) with `ImportNote::iat_range(&self) -> Option<(u32, u32)>` (`:1634`); the diagnostics code `rdex::diagnostics::IMPORT_DESCRIPTOR_UNNAMED: &str = "PE0120"` (`Degraded`) | a dump's module read the way its file is read — one core, so the two cannot drift; the names come from the lookup tables the loader leaves alone. A descriptor with no lookup table (none in `System32`, measured; 48 third-party images on this host) cannot be named from a bound IAT and is noted, with the range `rebuild_imports_from_memory` resolves. The oracle holds every `System32` module of a full dump to its file (8,222 imports and 3,328 delay-load imports equal, 5,157 naming an API-set contract and 393 a forwarded export, all as declared) and the core to `object` 0.40's reader it replaced over 6,066 System32 and SysWOW64 images (865,848 imports and 134,374 delay-load imports equal) | nothing for the additions (no baseline move, no `breaking:` line). **Same signatures, different answers** in `read_pe_imports` / `read_pe_delay_imports`: (1) an image whose `source()` is `ImageSource::Mapped` (`PeImage::from_mapped_memory`) or `ImageSource::Dump` (your `vect-image` tags dump copies so) is read **as memory**: a descriptor with no lookup table is left out and noted (`read_pe_imports_with_notes`, `PE0120` through `read_pe_imports_with_diagnostics`, the function map and type recovery) — before, its bound `FirstThunk` was read as names, which on PE32 turned a bound address ≥ 2^31 into a wrong `Ordinal`, and on PE32+ refused the whole directory; then, on hostile input only, each now a refusal: (2) a thunk list ends at a thunk whose *whole* value is zero (`object` stopped at 31 zero low bits); (3) a named thunk wider than a 32-bit RVA is `ThunkNotAnRva` (`object` masked it); (4) a library or import name over `MAX_IMPORT_NAME_LENGTH` (4,096) is refused as the export readers refuse theirs; (5) a hint/name entry with an empty name is `EmptyImportName` (the old reader answered `Named("")`); (6) a descriptor the file marks bound (`TimeDateStamp != 0`) with no lookup table is `BoundWithoutLookupTable`. On the 6,066 shipped images, (2)–(6) occur 0 times. The `anyhow` messages are reworded (the image is named, `object`'s own sentence is gone); the `MAX_*` names they carry are unchanged |
| `MinidumpLoader::captured_ranges()` and the regions of `create_memory()` corresponded by construction (both came from `MinidumpMemory::new`), but nothing said so or tested it, and nothing told a caller which region's permission was the dump's word; a descriptor whose exclusive end would be 2^64 or more loaded, and `captured_ranges()` / `find_region` near it overflowed (a panic in a debug build, a wrapped end in a release one); a dump carrying both memory lists loaded with every `MemoryListStream` range in no region, silently; a region spanning memory-info entries with different protections took the first one's, reported as recorded; `MinidumpMemory::protect` overflowed on a range reaching 2^64 | **additive, 2026-09-24, task R4 (VectRE R4)** — `MinidumpLoader::captured_regions(&self) -> impl ExactSizeIterator<Item = CapturedRegion<'_>>` (`rdex/src/minidump_loader.rs:1058`); `rdex::CapturedRegion<'a>` (`Clone, Copy, Debug`; private fields; `rdex/src/minidump_memory.rs:260`) with `start() -> u64`, `end() -> u64` (exclusive, never wraps), `size() -> usize` (never 0), `bytes() -> &'a [u8]` (the dump's bytes, borrowed from the loader, no copy), `permissions() -> Permission`, `protection_source() -> ProtectionSource`, `contains(address: u64) -> bool`, `bytes_at(address: u64, len: usize) -> Option<&'a [u8]>` (your `bytes_at` shape: `None` unless all of `[address, address + len)` is in this region); `rdex::ProtectionSource` (`#[non_exhaustive]`, `Copy, Eq, Hash`, `serde` behind the feature; `rdex/src/minidump_memory.rs:200`): `Recorded`, `Unrecognised` (described with a value that is not a Win32 constant: denied), `Undescribed` (the info stream does not cover the base: RWX guessed), `NoInfoStream` (RWX guessed, `protections_are_synthetic()`), `Mixed` (fix round 1: the entry at the base carries a Win32 constant, but a later byte of the region lies under another protection value or under no entry; the permission is the head's), plus `is_guess(self) -> bool` (true for every variant but `Recorded`, `Mixed` included: a region has one permission, and for a mixed one "the dump said this region is X" would be false); `MinidumpMemory::unaddressable_regions(&self) -> &[(u64, usize)]` (`rdex/src/minidump_memory.rs:786`). **The contract, documented on `captured_regions`:** one region per non-empty descriptor of the memory list the dump serves (`Memory64ListStream` if present, else `MemoryListStream`), **never merged, never split**; ascending and disjoint (an overlapping list is refused at load, as before); `captured_ranges()` **is** the iterator's `(start, end)` in its order (now defined from it); each captured range is exactly one region of `create_memory()`: same start, end, bytes and permission, and `find_region` anywhere in the range answers that region; `guessed_protection_regions()` is exactly the regions whose source is `Unrecognised`, `Undescribed` or `Mixed` (now derived from the same per-region sources). **The permission rule** (also on `CapturedRegion::permissions`): one permission per region, the memory-info entry at the region's **base**; when the info list describes the rest of the region another way the source is `Mixed`, so read `permissions()` and `protection_source()` together. The bytes are the dump's, not a `CowMemory` overlay's. **Each call rebuilds the view** (O(n log n) in the ranges, no bytes copied): call `captured_regions()` / `captured_ranges()` once and keep the result, not per lookup. **Why not merged:** the writer cuts its descriptors where the protection or the allocation changes, so no two adjacent descriptors share both protection and allocation base (asserted below), and a merge would give one region two permissions or join two allocations. **Asserted on every run** by the host oracle, for all three writer shapes (Normal, Normal+FullMemoryInfo, FullMemory+FullMemoryInfo): 0 empty and 0 overlapping descriptors, 0 descriptors spanning two memory-info entries, 0 with mixed protection, 0 adjacent pairs sharing both protection and allocation base (the pairs a merge could honestly join), neither dump carrying both lists, and at least one adjacent pair in the full-memory dump. **One-off counts, 2026-09-24** (they move with the process's thread count, so they are printed, not asserted): 23..38 descriptors in the Normal shapes with 0 adjacent pairs; 113..125 descriptors in the full-memory dump with 64 adjacent pairs, 0 of them sharing a protection (a fact about that process's layout: the writer also cuts at allocation-base changes, so it is printed, not asserted). So a section that spans two captured ranges still needs your IMG-8 chunking: `bytes_at` of one region answers for one range only. **Changed answers, same signatures:** (1) a dump holding a descriptor whose exclusive end would be 2^64 or more (so a byte at `u64::MAX` can never be captured) is now refused at load (`captured range at … has its exclusive end at 2^64 or beyond …`), and `MinidumpMemory::new` leaves such a range out and lists it in `unaddressable_regions()`; no user-mode dump has one. (2) A dump carrying both a `MemoryListStream` with any descriptor and a `Memory64ListStream` is now refused at load (`minidump carries both a MemoryListStream (n descriptors) and a Memory64ListStream; rdex reads one address space from one list …`); an empty `MemoryListStream` beside the 64-bit one still loads; no `MiniDumpWriteDump` shape writes both. (3) A region whose span the info list describes more than one way now answers `Mixed` and appears in `guessed_protection_regions()`, where before it was silently `Recorded`; its permission is unchanged. (4) `MinidumpMemory::protect` with a range whose end would be 2^64 or more answers `EmulatorError::InvalidArgument` naming the range, as remu64's own backings do, instead of overflowing. Tests: `rdex/tests/captured_regions_test.rs` (a deterministic property over 512 synthetic lists whose protection oracle walks the info entries independently, reach floored per case: unsorted, adjacent, empty, overlapping, 32- and 64-bit lists, all five sources; named tests for each refusal and for `Mixed`), `minidump_host_oracle.rs::every_captured_range_of_a_real_dump_is_exactly_one_region_of_its_memory`, `minidump_memory::tests::a_protect_whose_range_passes_the_top_of_the_address_space_is_refused` | nothing required (additive). Optional: build the image map from `captured_regions()` rather than `captured_ranges()` + `memory.permissions(start)`, which gives you the permission's source too, and treat `Mixed` like the other guesses. A dump with a range reaching 2^64, or with both memory lists, no longer loads |
| — (VectRE named eleven rdex modules and the crate root directly; nothing said which of those items VectRE relies on, so a change to one could land anywhere) | **additive, 2026-09-24, task R11 (VectRE R11)** — `pub mod rdex::facts` (`rdex/src/facts.rs`; `rdex/src/lib.rs:107`): 76 `pub use` re-exports, each from the module that defines the item, and one constant, `rdex::facts::FACTS_VERSION: u32 = 1` (`rdex/src/facts.rs:94`), which tracks **membership plus every declared break**: it moves when an item is added to or removed from the facade and whenever a declared break moves `rdex/semver-baseline.rev` (to a facade item or anywhere else in rdex or remu64), and on nothing else. The item list, by group, is §6. `rdex/facts.recorded` is the facade's history (one block per version with its `baseline:`, and `+`/`-`/`~` per path); `rdex/tests/facts_test.rs` is red unless the facade, the record, the number and the semver baseline agree, and the gate's `api` step is red when a published block (one at or behind `refs/facts/published`, which only a green gate on `main` moves, or `origin/main`) is edited rather than a new one appended | one place to import from, and one number that moves whenever what it offers moves or a break is declared | nothing required (additive: every old path still resolves to the same item). Import from `rdex::facts` as you touch each file; optionally pin `const _: () = assert!(rdex::facts::FACTS_VERSION == 1);`, from a commit at or behind `refs/facts/published` or `origin/main` (past both, local `main` is not yet final; the marker is local to remu64's clone and checked there, §6), so every later facade change and every declared break stops your build at one line. §6 has the rule |
| `rdex::function_map::FunctionMap` derived `PartialEq, Eq` over every field (its diagnostics, the build's step count and its lookup indexes included), had no `Hash` and no fingerprint, and was not in the facade; you assemble seeds and names yourself from `pe_seeds`, `pe_exports` and `pointer_tables` | **additive, 2026-09-24, task R7 (your request R7)** — `FunctionMap::fingerprint(&self) -> FunctionMapFingerprint` (`rdex/src/function_map.rs:1882`), taken once at the end of every build; `rdex::function_map::FunctionMapFingerprint` (`:875`; `Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord`, `Debug`, `Display` as 64 lower-case hex digits, `serde` behind the feature) with `as_bytes(&self) -> &[u8; 32]` (`:883`); `impl PartialEq + Eq for FunctionMap` (`:904`) and `impl Hash for FunctionMap` (`:927`, hashes the fingerprint). **`==` means "the same facts"**: `base`, `is_64_bit`, `functions()`, `candidates()`, `data()` and `managed()` (its own diagnostics aside), each in the map's documented order (sorted by start; evidence in the order the tables were read; aliases in rank order). **Not compared:** `diagnostics()` (carried beside the facts: `of_file` and `of_mapped_memory` prepend the loader's notes after the build, so the same image read two ways would otherwise differ; on System32 it is 1 or 2 entries), `build_work()`, and the lookup indexes (built from the facts). `==` compares fingerprints first and, only when they are equal, every fact, so equality never rests on the hash; in a debug build both halves run and must agree. **The fingerprint:** SHA-256 (`sha2`, already a dependency) over a fixed encoding written field by field and variant by variant (`rdex/src/function_map/fingerprint.rs`: little-endian integers at their own width, `u64` lengths, UTF-8 strings after their length, a tag byte per `Option`/`Result`/variant written out, never the discriminant or `std::hash::Hash`), opening with the domain string `rdex::function_map::FunctionMap facts v1`. It is stable across runs, threads, platforms and Rust versions; a change to it is a new domain and four recorded fingerprints go red by name (a hand-built map holding every variant of every encoded enum, the two native fixtures, and the C# fixture with its MVID zeroed). The encoding is also held without them (fix round 1, I1): every encoded enum's tags are pairwise distinct over a variant list the compiler holds exhaustive, and a change to each field the encoder writes — read out of `fingerprint.rs` itself, a new field included the moment it is encoded — must move the fingerprint, `Some` payloads separately from the `Some`/`None` tag. **The shape:** `Arc<FunctionMap>`, no wrapper (`Arc<T: Eq>` compares pointers first; `Hash` forwards); `FunctionMap: Send + Sync + Eq + Hash + Clone + Debug + 'static` is pinned by a test. With `serde` neither the fingerprint nor the lookup indexes are serialised: a map read back rebuilds both from its facts, an index in the blob (an older rdex wrote them) is ignored, and the gate's `clippy-no-pdb` step runs that read (fix round 1, M1 and M2). **Cost, measured 2026-09-24** (release, host not idle; `RDEX_FINGERPRINT_COST_IMAGES="C:/Windows/System32/mshtml.dll;<FuncPEval chrome.dll x64>" cargo test --release -p rdex --lib fingerprint_cost -- --ignored --nocapture`): mshtml (24 MB, 73,956 functions) build 417 ms of which the fingerprint 8.6 ms (2.1%); Chromium x64 chrome.dll (187 MB, 555,911 functions) build 3.26 s, fingerprint 65 ms (2.0%); `==` on two equal maps built apart 2.6 ms and 21 ms (the full fact compare), on one `Arc` or on maps that differ well under a microsecond; memory +32 bytes per map | one input you can hand salsa, whose equality is "same facts", so the seeds and names come from rdex's ~2.8k lines of evidence and ranking instead of a second assembly in `vect-image` | nothing required (additive: no signature moved; `cargo semver-checks` against the last declared move, `4b5dbe8`, says no semver update for `rdex` and `remu64`). What changed in behaviour: `FunctionMap`'s `==` no longer compares diagnostics or the build's step count (nothing in rdex or your sources compared two maps; grep 2026-09-24). **To take seeds and names from the map** (`FunctionMap::of_file(bytes)` for a file, `FunctionMap::of_mapped_memory(memory, base, types)` per dump module; imports from `rdex::facts`, version 3): the entry point is `Evidence::Seed(EntryKind::EntryPoint`/`DllMain)` named `Name::HeaderDerived`; exports are `Evidence::Seed(EntryKind::Export { ordinal })` named `Name::Exported` / `Name::ExportedOrdinal` (spelled `#N`; you spell `ord_N`), the other names of the same address in `aliases`, a data export a `DataSymbol` of kind `ExportedData`; TLS callbacks, Guard CF and SafeSEH entries are `Evidence::Seed` of their `EntryKind`; scope filters and handlers come through `pe_seh` (a scope table recognised by the handler's name, its code shape or its structure) and the `UNWIND_INFO` language handlers as `EntryKind::ExceptionHandler`, which you do not seed today; `.pdata` is `extent` and `fragments` (chained and `RUNTIME_FUNCTION_INDIRECT` entries joined to their primary, which your `bounds_of_pe` does not follow for indirect entries). **Where the map and your assembly differ — decide on your side:** (1) `GuardEHContinuationTable` and `GuardLongJumpTargetTable` entries are **not** starts in the map (an EH continuation target and a `setjmp` return address are points inside a function); you seed both as trusted `SeedKind`s, which can split a function at a resume point; the map names only the tables (`__guard_eh_cont_table`, `__guard_longjmp_table`). (2) A C++ EH `SeparatedSegment` funclet is not a start in the map (a separated segment continues a funclet); your `Other` seeds it. (3) The map has no pointer-table shapes: slots of COM vtables and of `FnSlice` tables (`pointer_tables`) are not an `Evidence` kind; the vtables type recovery finds (MSVC and Itanium through their RTTI, Rust trait-object vtables by their header) give `Evidence::VtableSlot` (type recovery runs in `of_file` and `of_with_type_recovery`), and on x64 a relocated pointer in read-only data gives `Evidence::RelocatedPointer` or, when the Guard CF table does not list it, a `Candidate`. Keep calling `pointer_tables_with_diagnostics` for those shapes until the map carries them. (4) A `.pdata` `BeginAddress` inside `int3` filler is moved to the first instruction in the map (`start`; `extent` keeps the table's number), and an entry that is filler end to end is not a function; your `FunctionBounds.start` is the raw `BeginAddress`. (5) The map names scope-table handlers with `HandlerNames` built from the imports and exports only; you add delay imports (your IMG-3), so a filter reached through a delay-load slot can be recognised by name on your side and only by shape or structure in the map (recorded as an rdex follow-up, not done in R7). (6) The two trust tiers do not line up (fix round 1, M4). Your code-checked tier (`SeedKind::needs_code_check`: `PointerTable` and `Other`) holds **every** C++ EH funclet — Catch, UnwindAction and SeparatedSegment. The map lists Catch and UnwindAction funclets in `functions()`, as starts its rules prove (`Evidence::Seed(EntryKind::CxxFunclet { .. })`), so taking them from the map promotes them from checked to trusted unless you keep checking that evidence kind; SeparatedSegment is (2). The map's own unproven tier, `candidates()`, is a different population: x86 `call rel32` targets and x64 relocated pointers the Guard CF table does not list. Every function carries the evidence that made it one, so you can keep code-checking any kind you do not trust. Of these six, (5) is the one fact you use that the map lacked — closed by task FACADE2 part B2 (the row below that says so); the rest are places the two assemblies decide differently |
| `rdex::function_map::Hit<'a>`, what `FunctionMap::lookup(rva) -> Option<Hit<'_>>` answers: `Function(&Function)` or `Data(&DataSymbol)`, an exhaustive enum, so a third kind of hit would have been an undeclared break for anyone matching it | **breaking, 2026-09-24, task R7 fix round 1** (commit `a8f3e9b`; `rdex/semver-baseline.rev` moved to its parent `9fc3aff`, `breaking:` line in the commit; `cargo semver-checks` reports exactly `enum_marked_non_exhaustive` on `Hit` against `9fc3aff`, and nothing for `remu64`) — `Hit` is `#[non_exhaustive]` (`rdex/src/function_map.rs:729`) and in the facade (`rdex::facts::Hit`; `FACTS_VERSION` 3, whose block is `breaking:` with `~ function_map::Hit`). The variants and their payloads are unchanged | the owner's ruling on review M3 of R7: `Hit` is in the contract through `FunctionMap::lookup` whether or not the facade re-exports it, so it is made extensible now, while nothing outside rdex matches it, rather than broken later | nothing today: VectRE names neither `function_map` nor `Hit` (grep of `VectRE/crates`, 2026-09-24). A `match` on `Hit` needs a wildcard arm (`_ =>`); rdex's own tests already had one |
| `rdex::pe_seeds::scope_seeds`, `cxx_seeds` and `rdex::pointer_tables::pointer_tables_with_diagnostics` each read the image's exception directory themselves (up to three reads of `.pdata` per open), and the pointer-table pass read the export and import directories again on every call, whatever the caller had already read | **additive, 2026-09-24, task R1 (VectRE R1, your IMG-5; fix round 1 the same day)** — `rdex::parsed_image::ParsedImage<'a>` (`rdex/src/parsed_image.rs:99`; `Debug, Clone`, `Send + Sync`; borrows the `PeImage`; each directory in a `OnceLock`, read on first use; also at the crate root): `ParsedImage::new(image: &'a PeImage) -> Self` (`:110`, reads nothing, cannot fail); `with_exception_directory(self, functions: impl Into<Cow<'a, [PeRuntimeFunction]>>) -> Self` (`:135`); `with_exception_directory_result(self, read: Result<&'a [PeRuntimeFunction], &PeExceptionError>) -> Self` (`:165`, hands in a refusal too: `pdata.as_deref()` of a `Result<Vec<PeRuntimeFunction>, PeExceptionError>`, the shape `exception_directory()` returns); `discarded(&self) -> &[String]` (`:192`); `with_exports(self, exports: impl Into<Cow<'a, [PeExport]>>) -> Self` (`:201`); `with_imports(self, imports: impl Into<Cow<'a, [PeImport]>>, notes: impl Into<Cow<'a, [ImportNote]>>) -> Self` (`:214`) — each `with_*` takes a borrowed slice or an owned `Vec`; `image(&self) -> &'a PeImage` (`:224`); `exception_directory(&self) -> Result<&[PeRuntimeFunction], &PeExceptionError>` (`:231`); `exports(&self) -> Result<&[PeExport], &PeExportsError>` (`:243`); `imports_with_notes(&self) -> Result<(&[PeImport], &[ImportNote]), &PeImportsError>` (`:256`). The readers over it (also re-exported at the crate root): `rdex::pe_seeds::scope_seeds_from_parsed(parsed: &ParsedImage<'_>, handler_names: &dyn Fn(u64) -> Option<String>) -> anyhow::Result<(Vec<Seed>, Diagnostics)>` (`rdex/src/pe_seeds.rs:502`); `rdex::pe_seeds::cxx_seeds_from_parsed(..)`, same signature (`:614`); `rdex::pointer_tables::pointer_tables_from_parsed(parsed: &ParsedImage<'_>, types: Option<&TypeInfo>, functions: &[PeRuntimeFunction]) -> Result<(Vec<PtrTable>, Diagnostics), PointerTablesError>` (`rdex/src/pointer_tables.rs:803`); `pointer_tables_from_parsed_with_symbols(parsed, types, functions, symbols: &dyn SymbolLookup)` (`:820`, same return; not in the facade). The old doors keep their signatures and are now one line each: build a `ParsedImage` and call the new reader | one read of each directory per image, shared by the three readers, or none at all when you hand in what `open_pe` already read. **Refusals keep their meaning:** building the context cannot fail; a directory that fails to read fails only the readers that need it, with the same typed error (a clone: `scope_seeds_from_parsed` on a refused `.pdata` returns the same `PeExceptionError` inside the same `anyhow::Error`, `pointer_tables_from_parsed` carries on and says `PE0065` in the same sentence). **A handed-in exception table is checked** against the headers (O(1)) and for order (O(n), no read of the image): its length must be the declared size / 12 (0 for PE32 or no directory; nothing fits a directory the reader refuses by size or bounds), its first and last entries the directory's, and (fix round 2) it must be sorted by `BeginAddress` (O(n) over the table); one that fails is discarded, the image's own is read, and `discarded()` says why — so an empty table handed in for a refused `.pdata` still gives today's error and `PE0065`. A refusal handed in is kept unless this image's reader cannot refuse (PE32, no directory). The exports and imports are not checked. **What is proved, and how:** (1) in the tree, on every host, hand-built fixtures pin each line R1 rewrote through every door (old, a context reading itself, everything handed in) — the scope and C++ EH funclets from a read and a handed-in `.pdata` (`parsed_image_host_oracle.rs`), a leaf function's jump-table range bounded by an **export**, imported Itanium vtables found through the **import** slots (`pointer_tables_test.rs`); the review's probe (the pass seeing no exports) and three more are red there; (2) `parsed_image_host_oracle.rs` (`RDEX_REQUIRE_PARSED_IMAGE_ORACLE`) proves on 26 shipped images (25 `System32` + 1 `SysWOW64`; `appverifUI.dll` optional) that **where a directory comes from changes nothing** — seeds, tables, diagnostics and errors by full `Debug` — since the old doors now wrap the new readers, it cannot compare with the code before R1; (3) **equality with `36ac88f`** was shown **once, off-line**, on those 26 images (identical digests, reproduced by the review): `rdex/tests/old_doors_digest.rs`, `#[ignore]`d, says how to rerun it against any base. **Measured, not gated (2026-09-24, release, mshtml, 3 × 15 interleaved runs, median of medians; the host was busy with another build):** open-to-seeds 641.7 ms with the old doors, 640.3 ms with one context reading itself, 643.3 ms with your tables handed in; one read of mshtml's `.pdata` (61,361 entries) is 0.10–0.15 ms, and the pointer-table pass (≈ 630 ms) is the whole cost, so the saving is below the run-to-run spread (±10 ms). The re-read was not a visible share of open time on this host; **the pointer-table pass is where your open time goes** | nothing required (additive; the old doors stay). To stop the re-reads: switch `open_pe` to the typed readers — `read_pe_exception_directory_typed`, `read_pe_exports_typed`, `read_pe_imports_with_notes_typed` (with the notes: they are not empty for an image you tag `ImageSource::Dump`) — and keep their `Result`s in your image struct beside the `PeImage`. A `ParsedImage` borrows the image, so it cannot live in that struct: build one per call, which is free (borrowed slices, and the check: O(1) against the headers plus one pass over the table): `let parsed = ParsedImage::new(&pe).with_exception_directory_result(self.pdata.as_deref());` then, for each of exports and imports **only if `Ok`**, `.with_exports(&exports[..])` / `.with_imports(&imports[..], &notes[..])` — on `Err`, leave it unset and the context reads it and gives the same refusal; never hand in an empty table for a refusal. Then `debug_assert!(parsed.discarded().is_empty(), "{:?}", parsed.discarded());` — a table the check discards (wrong length, wrong ends, not sorted) is read again from the image, so the answers stay right, but it means your stored tables are not this image's, which is a bug on your side worth hearing about in a debug build. Then call the three `_from_parsed` readers on `&parsed`. `FACTS_VERSION` 3 → 4 (§6) |
| `rdex::winapi::ExceptionState { vectored: Vec<(u64, u64)>, landing, depth, last_unhandled, int3_is_no_op, .. }` — five `pub` fields | **2026-09-24, wave 6 task H2-C** — those five fields are no longer public: `vectored` is a private ordered list (`rdex/src/winapi/exceptions.rs`, `VectoredList`), read through the new `ExceptionState::vectored_handlers() -> impl Iterator<Item = (u64 /*handle*/, u64 /*handler*/)>` (call order) and `vectored_len()`; `landing`, `depth`, `last_unhandled` and `int3_is_no_op` are `pub(crate)` and read through the doors that already existed (`has_pending_landing()`, `depth()`, `last_unhandled()`, `int3_is_no_op()`; `WindowsEnvironment::take_unhandled_exception` and `keep_int3_as_no_op` to take or set). `add_vectored`, `remove_vectored` and `unhandled_filter` are unchanged. And an answer that changes under unchanged signatures: a dispatch now reads the vectored list **as it is when each handler returns** — a handler that a called handler removed is not called, one it registered at the tail is, one it registered at the head is not, and a handler removed while a call of it is in flight (it removed itself) stays in the list, so a dispatch nested inside that call still calls it, until the call returns (fix round 1, measured); a handler removed **twice** during its own call answers 1 both times, is unlinked by the second, and the run then ends naming the host's fail-fast `STATUS_STACK_BUFFER_OVERRUN` (fix round 2, measured). **Unmeasured**: a handler call abandoned by an unwind (a nested exception handled by a frame outside the handler, or `RtlRestoreContext` out of it) — the emulator ends that call and unlinks the entry on its removal; the host most likely keeps it referenced, so linked and still called, for good — where it used to call a copy taken at the fault | the list was a `Vec` cloned in full on every fault and shifted in full for every `First = 1` registration, so a guest could make each fault or each registration cost O(n) host work; now both ends and removal are O(log n) and a dispatch costs O(log n) per handler it calls, counted in `rdex`'s unit tests at a million registrations. The live-list rule is this host's, measured by `rdex/tests/guest_limits_host_oracle.rs` (O-V, 2026-09-24, every log: `ACDF` with D at the tail, `ACF` with D at the head, `ABCF` when A removes itself, `ABabcCF` when B removes itself and raises inside its own call, and `ABac` then the process ending with `STATUS_STACK_BUFFER_OVERRUN` (0xC0000409) when B removes itself twice and raises — both removals returned 1) under the new strict variable `RDEX_REQUIRE_GUEST_LIMITS_ORACLE`. The four other fields had waited since wave 5 (L7) for a declared baseline move, and go in this one | nothing (grep 2026-09-24 over the VectRE source: no `ExceptionState`, no `rdex::winapi` path). A reader of the old `vectored` field calls `vectored_handlers()`. **Declared break**: `rdex/semver-baseline.rev` moves to `9a51739`, `FACTS_VERSION` to 5 (§6) |
| `rdex::winapi::object::HandleTable` with no live-handle limit (it stopped only when its numbering reached `LAST_OBJECT_HANDLE`), `CreateOutcome::{Created, Existing, KindMismatch, Exhausted}`, `HandleTable::open_named(kind, name) -> Option<u64>`, `HandleTable::duplicate(handle) -> Option<u64>`; `rdex::winapi::etw::EtwProviders::register(guid) -> u64` with no cap (the handle numbering used `wrapping_add`) | **2026-09-24, wave 6 task H2-D** — breaking: `CreateOutcome` gains `TableFull` (the enum is not `#[non_exhaustive]`); `open_named(kind, name) -> Result<Option<u64>, IssueRefusal>` and `duplicate(handle, close_source: bool) -> Result<Option<u64>, IssueRefusal>`, with the new `IssueRefusal::{TableFull, Exhausted}` (and `.outcome()`); `EtwProviders::register(guid) -> Result<u64, RegisterRefusal>`, with the new `RegisterRefusal::{PoolFull, HandlesExhausted}`. Additive: `object::{PROCESS_HANDLE_TABLE_ENTRIES = 0xFF0000, ERROR_NO_SYSTEM_RESOURCES = 1450}`, `HandleTable::{with_table_limit, table_limit}`; `etw::{ETW_REGISTRATIONS_PER_PROCESS = 2047, ETW_REGISTRATIONS_HELD_AT_START = 18, ERROR_OUTOFMEMORY = 14}`, `EtwProviders::held`. And answers that change under unchanged signatures (the kind `cargo semver-checks` cannot see): a guest's `CreateEventW`/`CreateMutexW`/`CreateSemaphoreW` (every spelling), `OpenEventW`/`OpenMutexW`/`OpenSemaphoreW` and `DuplicateHandle` answer `NULL`/`FALSE` with last error 1450 once the table holds `0xFF0000` live handles (seeded ones included); `DuplicateHandle` with `DUPLICATE_CLOSE_SOURCE` closes the source before it makes the duplicate, so it succeeds on a full table; `EventRegister`/`EtwEventRegister` returns 14, sets last error 14 and writes 0 into `*RegHandle` once the process holds 2,047 registrations, counting 18 it is taken to have started with; `HandleTable::default()` and `EtwProviders::default()` are now `new()` (the derived ones started their numbering at 0) | a guest could create handles or ETW registrations until the host ran out of memory — the table held 148.6 host bytes per live handle, measured — where Windows stops it at a limit; both limits are copied from this host and measured again by `rdex/tests/guest_limits_host_oracle.rs` (O-H: 76 open + 16,711,604 created = `0xFF0000`, then 1450 from every creating call; O-E: 2,047 held at the failure in three children, per process not per GUID, 14 returned and set, the out-parameter zeroed). The table holds its live handles only (a high-water mark and a map of the live ones, keyed by index) and an object slab with a free list: 51.7 host bytes per live handle at the full table, and a create/close loop leaves its memory flat (D3, and I1 of the fix round). **Declared divergences**: handle numbering stays monotonic — Windows reuses values, this table never does, so "closed" stays distinguishable from "never issued" (owner's decision on H2, 2026-09-22) — so a `DUPLICATE_CLOSE_SOURCE` duplicate has a new value where the host's has the source's; a guest lifted without a dump's handle stream starts with no handles where a real process holds dozens; and a guest starts with 18 ETW registrations held, which is what the oracle's child held, since a dump does not record the number | nothing (grep 2026-09-24 over the VectRE source: no `rdex::winapi` path). **Declared break**: `rdex/semver-baseline.rev` moves to `e97cfe2` (task H2-C's commit), `FACTS_VERSION` to 6 (§6) |
| the 64-bit heap (`GetProcessHeap`, `PEB.ProcessHeap`) at `0x7FFC_0000_0000` and the import trampolines at `0x7FFE_0000_0000` — both inside the range Windows loads 64-bit DLLs into — were moved only by `install`'s retry (heap: 64 steps of 1 MiB up; trampolines: 256 steps of 64 KiB up), which never told the layout: a process holding more than 64 MiB from the heap base, or 16 MiB from the trampoline base, made `install_windows_environment` refuse, and a retry that succeeded left `layout.heap()`/`layout.trampolines()` naming bands nothing was mapped in. At 32 bits a heap base covered for 2 MiB was installed at `0x7020_0000`, in the synthetic TEB's band. `PEB.ProcessHeap` of a `PeProcess` was republished as the real heap only by `FunctionExecutor::install_windows_environment`; a caller installing an environment from `WindowsEnvironment::from_process` itself kept the default band's base there | **2026-09-24, task H10 (+ fix round 1)** — the same signatures and two **additive** methods, `rdex::AddressSpaceLayout::with_heap_placed(self, process: &dyn rdex::ProcessTrait, is_mapped: impl Fn(u64) -> bool) -> anyhow::Result<Self>` and `with_trampolines_placed` (same signature; both `rdex/src/address_space.rs`). They run the stack's search (`highest_free_top`, downward from the preferred top, over captured ranges and modules byte-exact, then `is_mapped` over the last candidate, stepping over every other band, floor 4 GiB at 64 bits and `0x40_1000` at 32), and `VMContext::new` and `WindowsEnvironment::from_process` place the stack, the heap and the trampolines in that order. A process with nothing on those bands gets exactly the old addresses. **Any overlap with a band, however small** — one captured byte, one module, one mapped page anywhere in the heap's 1 MiB — now moves it, where the retry used to move such a heap 1 MiB up (to `0x7FFC_0010_0000`) and the process ran on: the heap goes to the highest free slot under the `VirtualAlloc` band that keeps a 1 MiB guard under it — `0x7FEF_FFE0_0000..0x7FEF_FFF0_0000` when that slot is free, lower when it is not — so **a small overlap that used to cost 1 MiB now puts the heap about 48 GiB lower**, below the whole image range, and every trace of such a process sees a different `GetProcessHeap`. A 32-bit heap or trampoline region goes to the highest free slot under whatever covers it, never in the TEB, PEB, trampoline or `VirtualAlloc` band. A moved band never ends within 1 MiB of a band above it (the guard). That changes BAND's stack too: a displaced 32-bit stack, which landed at `0x70F0_0000..0x7100_0000` flush under the `VirtualAlloc` band, now lands at `0x70E0_0000..0x70F0_0000`, and a 1 MiB stack no longer fits in the 1 MiB gaps between the 32-bit bands (`0x7010_0000..0x7020_0000` and the others), so it goes lower still; the guard is one-sided — it keeps space above a moved band's **end**, while a stack overflows downward from its base. `install`'s retry still decides for memory mapped **after** placement (a caller mapping over `layout().heap()` before `install`): where it moves a band into free space the layout adopts the move (`layout.heap()`, `layout.trampolines()` and `executor.vm_context.layout` follow), and where it would move one into another band, or end one inside the guard (a displaced 64-bit heap stepped flush against `VirtualAlloc`), `install` refuses, naming that band or the guard and `with_heap_region` / `with_trampoline_base`, and unmaps the region the retry had mapped, so recovering on the same engine finds no stray read/write megabyte or `INT3` page; installing again unchanged gets the same refusal. After `install`, `environment.layout()` is the authority: `FunctionExecutor` copies it into `vm_context.layout`, but a `VMContext` you built yourself for the `from_process` path keeps its placed layout and does not follow a retry move. `PEB.ProcessHeap` is republished by `WindowsEnvironment::install` itself, so **every path that installs the heap** — the executor, and `from_process` + your own `install` — leaves it equal to `GetProcessHeap`, at both widths (`PEB32` too); an environment built with `new` / `for_layout` has no synthetic PEB to republish. `with_heap_region` / `with_trampoline_base` still name an address by hand and are not re-placed | the class BAND fixed for the stack: the DLL base is chosen once per boot, so no fixed address inside that range is clear in every process, and the retry's reach was a number, not a rule; the 32-bit retry could walk into a neighbouring band because it asked the engine and not the layout | nothing, unless a consumer hard-coded `0x7FFC_0000_0000` or `0x7FFE_0000_0000`: read `GetProcessHeap`'s answer, `environment.state().heap.handle()` or `layout.heap()` / `layout.trampolines()` instead. `cargo semver-checks` **cannot see this**: no signature, variant or visibility changed (the two methods are additive), so no `breaking:` line, no baseline move, and nothing in the `rdex::facts` facade, which does not re-export `AddressSpaceLayout` |
| — (in rdex, reachable only at their module paths: `vect-image` would have named `rdex::pe_image`, `rdex::pe_imports_rebuild` and `remu64::memory` past the facade for them) | **additive, 2026-09-24, task FACADE2 (the owner-relayed request of 2026-09-24: "MappedSection, ImageMemory, MemoryRegionRef, rebuilding imports from memory")** — `rdex::facts` version 7, +15 items, nothing re-typed. The items and their signatures, unchanged: `pe_image::MappedSection { name: String, rva: u32, mapped_size: u32, virtual_size: u32, raw_size: u32, characteristics: u32, permission: Permission }` (`rdex/src/pe_image.rs:127`; `Clone, Debug`; `end_rva(&self) -> u32`), what `PeImage::sections(&self) -> &[MappedSection]` answers; `pe_image::ImageMemory<'a>` (`:2276`; private field; `ImageMemory::new(&'a PeImage)`, and `PeImage::as_memory(&self) -> ImageMemory<'_>`), a read-only `MemoryTrait` over the mapped image; `remu64::memory::MemoryRegionRef<'a> { address: u64, data: &'a [u8], permissions: Permission }` (`remu64/src/memory.rs:179`; `Clone`), what `MemoryTrait::find_region` answers; `pe_imports::iat_range_from_memory(memory: &dyn MemoryTrait, base: u64) -> anyhow::Result<Option<(u32, u32)>>` (`rdex/src/pe_imports.rs:1709`), the `iat` the rebuild takes; and the rebuild of wave 6 task 7 (`rdex/src/pe_imports_rebuild.rs`): `rebuild_imports_from_memory(memory: &dyn MemoryTrait, base: u64, iat: (u32, u32), modules: &[ModuleInfo], exports_of: &ExportsOf<'_>) -> anyhow::Result<(Vec<PeImport>, Vec<u32>)>` (`:627`), `rebuild_imports_from_memory_typed(..same..) -> Result<RebuiltImports, PeImportsRebuildError>` (`:641`), `rebuild_imports_from_memory_with_diagnostics(..same..) -> Result<(Vec<PeImport>, Diagnostics), PeImportsRebuildError>` (`:658`), `find_iat_candidates(memory, base, modules, exports_of) -> anyhow::Result<Vec<(u64, u32)>>` (`:762`) and `find_iat_candidates_typed(..) -> Result<Vec<(u64, u32)>, PeImportsRebuildError>` (`:772`), `rebuild_delay_imports_from_memory(memory, base, modules, exports_of) -> anyhow::Result<(Vec<PeImport>, Vec<u32>)>` (`:962`) and `rebuild_delay_imports_from_memory_typed(..) -> Result<RebuiltImports, PeImportsRebuildError>` (`:974`); the types those name: `ExportsOf<'a> = dyn Fn(u64) -> Option<Vec<PeExport>> + Sync + 'a` (`:94`, a type alias), `RebuiltImports { imports, unresolved: Vec<UnresolvedSlot>, aliases: Vec<(u32, Vec<String>)> }` (`:312`), `UnresolvedSlot { iat_rva: u32, value: u64, module: Option<String> }` (`:298`), `PeImportsRebuildError` (`:105`) — all three already `#[non_exhaustive]` since task 7. **Checked before exposing:** `ImageMemory` has a private field and a constructor (nothing to change); `RebuiltImports`, `UnresolvedSlot` and `PeImportsRebuildError` are `#[non_exhaustive]` (nothing to change); `MemoryRegionRef` stays constructible **on purpose** — every `MemoryTrait` implementor outside remu64 builds one in `find_region` (rdex's `ImageMemory` and `MinidumpMemory` do), so `#[non_exhaustive]` or private fields would break every backing, yours included if you write one; `MappedSection` was the one that needed a change, made as a declared break (version 8, the next row). Not added: `ImportDirectoryBuilder`/`RebuiltImportDirectory`/`ThunkWidth` (writing a new import directory is a dumper's job; you did not name it), `pe_imports::iat_range` (the file's directory 12; `PeImage::data_directory` answers it), `MemoryRegionMut` (only `find_region_mut` answers it, and you read) | nothing: additions only; import them from `rdex::facts` |
| `rdex::pe_image::MappedSection { name, rva, mapped_size, virtual_size, raw_size, characteristics, permission }` — seven `pub` fields, constructible with a struct literal outside rdex | **breaking, 2026-09-24, task FACADE2** (`rdex/semver-baseline.rev` moved to the commit's parent `4cd7765`, `breaking:` line in the commit; `cargo semver-checks` reports exactly `struct_marked_non_exhaustive` on `MappedSection`, at its three paths — `rdex::pe_image`, the crate root, `rdex::facts` — against `4cd7765`; `rdex::facts` version 8, `~ pe_image::MappedSection`) — the same seven `pub` fields, readable as before, and the struct is `#[non_exhaustive]` (`rdex/src/pe_image.rs:127`): it cannot be built or destructured without `..` outside rdex | only the loader builds one, and that is what makes its fields agree: `permission` is `characteristics_to_permission(characteristics)`, and `rva + mapped_size` is checked against `SizeOfImage` at load, so `end_rva()` (an unchecked `u32` add) cannot overflow — a section built outside rdex held neither; and a field the loader already reads (the raw data's file offset, say) can now be added without another break. Exposed through the facade in version 7, so the break comes before you name it | nothing (grep of VectRE `stage-quality-hardening`, working tree of 2026-09-24: the only `MappedSection` in VectRE is its own struct in `crates/vect-db/tests/oracle3/mod.rs`; no rdex `MappedSection` is built or destructured). A pattern on it spells `MappedSection { rva, mapped_size, .. }` |
| `rdex::function_map::FunctionMap::of(&PeImage, Option<&TypeInfo>)` read `.pdata`, the exports and the imports itself and then called `cxx_seeds`, which read `.pdata` a second time; nothing let the map share a `ParsedImage` with the seed and pointer-table readers (R1's follow-up), and `ParsedImage` held no delay-load imports | **additive, 2026-09-24, task FACADE2 part B1** — `FunctionMap::of_parsed(parsed: &ParsedImage<'_>, types: Option<&TypeInfo>) -> FunctionMap` (`rdex/src/function_map.rs:1258`), which takes the exception directory, the exports, the imports **with their notes** and the delay-load imports from the context; `FunctionMap::of` is now `of_parsed(&ParsedImage::new(image), types)`, and `of_with_type_recovery`, `of_mapped_memory` and `of_file` go through it. `ParsedImage` gains `with_delay_imports(impl Into<Cow<'a, [PeImport]>>) -> Self` (`rdex/src/parsed_image.rs:252`) and `delay_imports(&self) -> Result<&[PeImport], &PeImportsError>` (`:322`), read by `read_pe_delay_imports_typed` on first use. **The same map:** `==`, the same fingerprint and the same diagnostics as `FunctionMap::of`, through a fresh context, one shared with `scope_seeds_from_parsed`/`cxx_seeds_from_parsed`/`pointer_tables_from_parsed` in your order, and one with every directory handed in, on the 26 images of `parsed_image_host_oracle.rs` (kernelbase, ntdll, shell32 and mshtml among them; `RDEX_REQUIRE_PARSED_IMAGE_ORACLE`); against the builder before FACADE2, by the fingerprint of every map at both revisions (`rdex/tests/function_map_digest.rs`, off-line; the report's numbers). **Read once:** a `cfg(test)` counter pins `(pdata, exports, imports, delay imports)` = `(1, 1, 1, 1)` for `of`, for `of_parsed` over a fresh context and over one shared with the three readers, and `(0, 0, 0, 0)` with everything handed in (it was `(2, 1, 1, 1)` for `of` before), on a crate-built image and on kernelbase. **Notes:** a handed-in import table keeps an image read back from memory's `PE0120` only when its notes are handed in with it (`with_imports(imports, notes)`), pinned on a `Mapped` and a `Dump` image with an unnamed descriptor at both widths (R1 review F3). What a handed-in import table cannot carry: the `PE0016` notes of reads from a zeroed tail (an image loaded under `TruncatedFilePolicy::MapWhatIsThere`); a context that reads the imports itself keeps them. Measured, not gated: the saved `.pdata` read is 0.10–0.15 ms on mshtml (R1's figure) against a ~417 ms build — the point is sharing one context, not speed | nothing required. To build the map from what `open_pe` already read: `FunctionMap::of_parsed(&ParsedImage::new(&pe).with_exception_directory(&pdata[..]).with_exports(&exports[..]).with_imports(&imports[..], &notes[..]).with_delay_imports(&delay[..]), None)` — the imports **from `read_pe_imports_with_notes_typed`, notes included** |
| `FunctionMap` named an x64 function's language handler for its scope table through the image's exports and its **import** thunks only (`HandlerNames` over the imports and exports), so a handler reached by a `jmp [slot]` thunk on a **delay-load** IAT slot had no name, and its scope table was read only if its data passed the structural test (R7's gap 5; your IMG-3 names it) | **2026-09-24, task FACADE2 part B2 — a changed answer under the same signatures, which `cargo semver-checks` cannot see: no baseline move, no `breaking:` line, no facts version, not a `~`** (a `~` is a declared break's, and this is not a break) — the map's handler names come from the imports **then** the delay-load imports (your IMG-3 order), and **the first listing of a slot RVA wins** (fix round 1, M1): on a slot both tables list — hostile input only — the **import-table** name names the handler. That differs from your IMG-3 today, which hands the same concatenation to `HandlerNames::new`; `HandlerNames` keeps the **last** value per slot, so IMG-3 lets the delay-load name win there — on switching to the map, that one hostile case answers the import's name instead. Pinned by `function_map::parsed_tests::on_a_slot_both_tables_list_the_import_table_name_wins` (red with the order reversed). The delay imports are taken from the context (`ParsedImage::delay_imports`, read once and shared with the delay-load stubs discovery already read, and on an x64 image only — a PE32 map reads no delay-load directory, as before FACADE2: fix round 1, M5), so such a handler is named (`__C_specific_handler` and the rest) and its scope table is read by name: its `__except` filters and `__finally` handlers become starts (`Evidence::Seed(EntryKind::ScopeFilter / ScopeHandler)`) even where the structural test would refuse the table. A refused delay-load directory names nothing here and stays one `PE0091`, from discovery. **Measured, 2026-09-24:** no answer moved on any real image this host has — the fingerprint of every map is identical before and after on 186 images (the 26 of `parsed_image_host_oracle.rs`, VectRE's `corpus`, the AdenLand game directory; `rdex/tests/function_map_digest.rs`), and the `function_map` host oracle prints the same figures (`RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1`), so no floor moved and no recorded fingerprint moved: where a real image's handler goes through a delay-load slot at all, its table already passed the structure. Pinned on a crate-built image (`function_map::parsed_tests`), whose delay-load-named handler's table fails the structure: its filter is a start, and is not with the delay-load directory handed in empty | nothing required; a map now agrees with your IMG-3 on this fact, so R7's gap 5 is closed |
| — (R9 had no store: nothing said which Windows metadata files the `TypeSeed` oracles compare against, or refused a host without them) | **2026-09-24, task R9 slice T0 — no rdex item, no facts version, no baseline move: test and gate only.** The pinned Windows metadata store: `Windows.Win32.winmd` (Microsoft.Windows.SDK.Win32Metadata 71.0.26-preview), `Windows.Wdk.winmd` (Microsoft.Windows.WDK.Win32Metadata 0.13.25-experimental) and their two `.nupkg` files, in `<metadata-store>` or wherever `RDEX_WIN32_METADATA` names; their SHA-256 values are in `rdex/tests/win32_metadata/mod.rs` (`PINNED`), the only authority, and the store's own `SHA256SUMS` is checked against it. `cargo xtask gate`'s pre-flight hashes every byte of every pinned file with xtask's own SHA-256 and refuses, at `[1/6]`, a missing file, a wrong digest or a `SHA256SUMS` line that is absent or disagrees, every one by name at once; the pass line is `metadata store: 4 file(s) verified by SHA-256 in <metadata-store>`. New strict variable `RDEX_REQUIRE_WIN32_METADATA_ORACLE`. | the R9 oracles that read the store (slices T1–T4: T1, T2, T3a, T3b and T4) compare rdex's readers with these exact files, and the files are under the Windows SDK licence, so they cannot be in git and are placed by hand | nothing in code. A host that runs remu64's gate from VectRE's side needs the store (§5) |
| — (`rdex::clr_metadata` kept every signature as its blob and did not read the `TypeSpec` table; nothing decoded a signature) | **additive, 2026-09-24, task R9 slice T1 — no facts version (M6: decoder internals stay out of `rdex::facts`), no baseline move.** `rdex/src/clr_metadata.rs` is now the directory module `rdex/src/clr_metadata/mod.rs`, paths unchanged. New: `rdex::clr_metadata::sig` — `decode_method_signature`, `decode_field_signature`, `decode_member_ref_signature`, `decode_type_spec_signature`, each `-> Result<Decoded<T>, SigError>`, and the tree they build: `SigType` (`Primitive`, `Pointer`, `ByRef`, `Pinned`, `SzArray`, `Array { element, shape: ArrayShape }`, `FnPtr`, `Modified { required, modifier, ty }` — custom modifiers kept —, `GenericInst { generic, args }`, `Var`, `MVar`, `Class`, `ValueType`), `MethodSig { header, generic_params, required_params, ret, params }`, `FieldSig`, `MemberRefSig`, `Primitive`, `Decoded { value, trailing }`, the `element` and `header` constant modules; `rdex::clr_metadata::{read_type_specs, read_clr_type_specs, ManagedTypeSpec}` (the `TypeSpec` rows, read beside `ManagedImage`, which is untouched, so the function map's fingerprint does not move). Every new type is `#[non_exhaustive]`. New codes `PE0106` `clr-signature-malformed` and `PE0107` `clr-signature-ceiling` (per signature, never the image); new ceilings `MAX_CLR_SIG_DEPTH = 64`, `MAX_CLR_SIG_PARAMS = 1024` and `MAX_CLR_SIG_BYTES = 65,536` (the longest real blob measured is 124 bytes; at the ceiling one decode holds at most 4.1 MiB (re-measured in T2 fix round 2, when lists stopped reserving from their declared counts; a signature that fails holds what it read)). Where SRM is looser than ECMA-335 the text agrees and `Decoded::non_canonical` marks the place (an element type written in more than one byte, an array of rank 0 or with more sizes or bounds than its rank), beside `Decoded::trailing`; T4 and T8 refuse a seed built from any. Held to `System.Reflection.Metadata`'s `SignatureDecoder` by `rdex/tests/clr_metadata_host_oracle.rs`, zero lines apart: 1,388,190 signatures of the host's 481 shipped assemblies, 341,922 of both pinned winmd files, 70,482 of the fixture's five builds, and 30,316 blobs from their bytes alone (every header and element byte, each compressed width's edges, both ceilings at the edge, 20,000 generated). Stricter than SRM in four named, pinned places: a type token whose row does not fit 24 bits (SRM reads TypeRef and TypeSpec row 0x1000001 as row 1), a type nested past 64 levels, a list past 1,024, a blob past 65,536 bytes | slice T1 of R9: the prototype reader (T4) and `ManagedSeeds` (T8) are built on a decoded tree, and a decoder that drops modifiers or misreads one width is wrong in every prototype after it | nothing: these are internals, reachable at their module paths and not in the facade. The first facade block of R9 is T3b's |
| — (`rdex::clr_metadata` read no `ImplMap`, `ModuleRef`, `ClassLayout`, `FieldLayout` or `Constant` row, and kept every custom-attribute value as its blob; nothing said which DLL a P/Invoke imports from, whether it sets the last error, how a struct is packed, what an enum's constants are, or what `SupportedArchitecture`, `NativeTypedef`, `Const` or `DoesNotReturn` says) | **additive, 2026-09-27, task R9 slice T2 — no facts version (M6: decoder internals stay out of `rdex::facts`), no baseline move.** New: `rdex::clr_metadata::interop` — `read_interop(file, &ClrReadLimits)` / `read_clr_interop(root, &ClrReadLimits)` returning `InteropTables { module_refs, impl_maps, class_layouts, field_layouts, constants, departures, diagnostics }` with the lookups `import_of`, `layout_of`, `offset_of` and `constant_of`, each answering `InteropEntry::{Row, Absent, Withheld}` (exhaustive on purpose, the one exception to `#[non_exhaustive]`: a fourth answer must break every caller; adding one is a declared break) so a withheld key is never read as a missing one (fix round 2; a seed built on a `Withheld` answer is refused or degraded by name, never defaulted), and `module_ref`, read **beside** `ManagedImage` (`read_managed_image` is unchanged, so the function map's fingerprint does not move); `ImplMapRow` with `exact_spelling`, `char_set`, `best_fit`, `throw_on_unmappable`, `supports_last_error`, `calling_convention`; `ClassLayoutRow`, `FieldLayoutRow`, `ConstantRow`, `ModuleRefRow`; `ManagedParam::{is_in, is_out, is_optional, has_default, has_field_marshal, is_return}` and `ManagedType::layout_kind` (accessors on rows already public); `ClrReadLimits` (the caller's total-rows budget, `MAX_CLR_TOTAL_ROWS` by default; the seam R9-T4 passes its own budget through). `rdex::clr_metadata::attributes` — `decode_attribute_value`, `AttributeContext::decode`, `decode_constant` / `ConstantRow::decode`, the trees `AttributeValue`, `AttrArg`, `AttrType`, `AttrValue`, `NamedArg`, `ConstantValue`, `DecodedValue { value, trailing, non_canonical }`, and the caller's type universe `AttributeTypes` (with `LocalTypes` for one image). Every new type is `#[non_exhaustive]`. New refusal `ClrMetadataError::RowsBudget` (under `PE0101`; the caller's budget); per value `AttrError` under new codes `PE0130` `clr-value-malformed`, `PE0131` `clr-value-ceiling`, `PE0132` `clr-value-type-unresolved`; and an interop entry ECMA-335 forbids — a key two rows name, or a `ClassSize`/`Offset` above `i32::MAX` — is **withheld from its lookup and named** (`InteropDeparture::{DuplicateKey, ValueOutOfRange}`, `InteropTables::withheld`, one `PE0133` `clr-interop-entry-withheld` entry per table in `InteropTables::diagnostics`), every other row of the file read (fix round 1; codes allocated at merge); new ceilings `MAX_CLR_ATTR_BLOB_BYTES = 65,536` (the longest real value measured is 2,282 bytes; at the ceiling one decode holds at most 3.0 MiB) and `MAX_CLR_ATTR_DEPTH = 16` (boxed values; real ones reach 1). Where SRM is looser than ECMA-335 the answer agrees and the place is recorded, never refused: `InteropTables::departures` (a table not sorted by its key, a `Constant` padding byte, a packing size), `DecodedValue::non_canonical` (a type code written wide, a boolean byte other than 0/1, a constructor header other than `HASTHIS`, an odd-length string constant). Held to `System.Reflection.Metadata` 10.0 (`GetImport`, `GetLayout`, `GetOffset`, `GetDefaultValue`, `Parameter.Attributes`, `ReadConstant`, `CustomAttribute.DecodeValue`) by `rdex/tests/clr_metadata_host_oracle.rs`, zero lines apart: the host's 481 shipped assemblies (267,486 attribute values, 174,786 constants, 8,593 imports), both pinned winmd files (Win32: 18,345 `ImplMap`, 1,250 `ClassLayout`, 4,523 `FieldLayout`, 156,755 `Constant` rows; 156,509 attribute values in the two files, every one decoded — `SupportedArchitecture` 692, `DoesNotReturn` 4, `NativeTypedef` 420, `NativeBitfield` 2,747 instances in Win32 and 2,142 in WDK), the fixture's builds and `interop.cs`, and 5,274 attribute values from their bytes in an image SRM's own `MetadataBuilder` writes, and the forbidden interop rows in a second such image (the size and the offset past `i32::MAX` answered alike — SRM's `GetLayout` refuses, its `GetOffset` answers "no offset"; the four keys named twice are rdex's `withheld` where SRM's binary search answers one row, the second of two for `ClassLayout`, `Constant` and `ImplMap` and the first for `FieldLayout`, pinned by name). Stricter than SRM in seven named, pinned places: a type token whose row does not fit 24 bits (SRM reads TypeRef row 0x1000001 as row 1), boxing past 16, a constructor past 1,024 parameters, a value past 65,536 bytes, a constructor signature or a generic `TypeSpec` past 65,536 bytes, a generic context's type nested past 64 levels. A decode holds no more than what it read, failing or not (fix round 1: nothing is reserved from a declared count) | slice T2 of R9: the prototype reader (T4) reads the DLL, `SetLastError`, packing and explicit offsets, enum constants and every win32metadata annotation from these, and the architecture rule (T3a) reads `SupportedArchitecture` | nothing: these are internals, reachable at their module paths and not in the facade. The first facade block of R9 is T3b's |
| — (in rdex, reachable only at their module paths, or not at all: `vect-image` reached past the facade for `rdex::demangle::any` in `rdex_gap.rs` (R18), held a copy of the loader's relocation walk in `relocs.rs::pointer_sites` (R17.1) and built a whole `FunctionMap` to read the RTTI types (R17.2); `vect-db` held a copy of `function_map::discovery::pdata_start`, which was private, in `queries::pdata_start` (R15)) | **additive, 2026-09-25, task FACADE3 (your R14 item 5, R15, R17, R18)** — `rdex::facts` version 10, +28 items (23, then 5 more in fix round 1), one visibility change, one new door (`relocation_blocks_of_typed`, fix round 1) and nothing re-typed. **R18:** `demangle::any(name: &str) -> Result<Demangled, DemangleError>` (`rdex/src/demangle/mod.rs:543`), `Demangled { flavor: Flavor, name: String }` (`:83`), `Flavor::{Msvc, Itanium, Rust}` (`:55`, `#[non_exhaustive]`, the field `Demangled` names), `DemangleError::{NotMangled { input }, Rejected { flavor, input, reason }, TooLong { flavor, input, max }, RenderingTooLong { flavor, input, max }, NoStack { flavor, input, reason }}` (`:99`, `#[non_exhaustive]`). **R17.1:** `pe_relocations::relocation_blocks_of(source: &dyn RelocationSource) -> anyhow::Result<(Vec<RelocationBlock>, Vec<LoadNote>)>` (`rdex/src/pe_relocations.rs:237`); `trait RelocationSource { fn image_bytes(&self) -> &[u8]; fn relocation_directory(&self) -> Option<(u32, u32)>; }` (`:213`; `PeImage` implements it); `RelocationBlock { page_rva: u32, size_of_block: u32, entries: Vec<(u16 /*type*/, u16 /*offset*/)> }` (`:179`; `Clone, Debug, PartialEq, Eq`); `IMAGE_REL_BASED_{ABSOLUTE = 0, HIGH = 1, LOW = 2, HIGHLOW = 3, HIGHADJ = 4, DIR64 = 10}: u16` (`:158`–`:168`); `pe_load_note::LoadNote` (`rdex/src/pe_load_note.rs:86`, `#[non_exhaustive]`), what the walk names what it accepted with (`UnalignedRelocationBlock { page_rva, size_of_block, .. }`, `PE1001`), and `pe_load_note::ExportTable::{Functions, Names, NameOrdinals}` (`:62`), which `LoadNote::ExportTableOutsideDirectory` names (fix round 1). **A broken chain keeps what came before it (fix round 1):** `pe_relocations::relocation_blocks_of_typed(source: &dyn RelocationSource) -> Result<(Vec<RelocationBlock>, Vec<LoadNote>), RelocationWalkError>` (`:247`) — the `Ok` answer is `relocation_blocks_of`'s; the refusal `RelocationWalkError { block_index: u32, offset: u32, refusal: RelocationRefusal, reason: String, blocks: Vec<RelocationBlock>, notes: Vec<LoadNote> }` (`:122`; `#[non_exhaustive]`; `Display` is `reason`, the same sentence `relocation_blocks_of`'s error carries) holds the blocks walked before the refused one and their notes, the refused block's index (`== blocks.len()`) and its header's offset in the directory, and `RelocationRefusal::{DirectoryOutsideImage { rva, size, image_size }, TrailingBytes { remaining }, BlockBelowHeader { page_rva, size_of_block }, BlockPastDirectory { page_rva, size_of_block, remaining }, TooManyBlocks { max }}` (`:63`; the enum and every variant `#[non_exhaustive]`: spell `BlockBelowHeader { size_of_block, .. }`). `relocation_blocks_of` itself still refuses a broken chain whole, as the loader does. **The walk works on the directory's bytes alone**, which is the dump case: it reads nothing outside `rva..rva + size` of `relocation_directory()`, so a source whose `image_bytes()` is the directory copied out of captured pages and whose `relocation_directory()` is `Some((0, len))` walks to the same blocks and notes as the whole image (pinned on `ntdll`, `combase` and `SysWOW64\kernel32` by `rdex/tests/facts_reexports_test.rs`); your copy's rules (a block `< 8` or longer than the rest refused, `(SizeOfBlock - 8) / 2` entries, `MAX_RELOCATION_BLOCKS` = `1 << 20`) are the walk's, and so is its answer on a broken chain once you read `relocation_blocks_of_typed`: your `a_broken_block_is_refused_but_what_came_before_it_is_kept` (one good `HIGHLOW` block, then a header with `SizeOfBlock` 4 — the site `base + 0x2010` kept, the refusal naming `SizeOfBlock`) is reproduced through `rdex::facts` alone by rdex's test of the same name in `rdex/tests/facts_reexports_test.rs`, with the torn header (`TrailingBytes { remaining: 5 }`) and the empty directory (`Ok`, no blocks). **R17.2:** `rtti::recover_types_typed(image: &PeImage, symbols: Option<&dyn SymbolLookup>) -> Result<TypeInfo, PeRttiError>` (`rdex/src/rtti/mod.rs:1659`), `recover_types_with(image, symbols, options: &RecoverOptions) -> Result<TypeInfo, PeRttiError>` (`:1669`), `recover_types_from_memory_typed(memory: &dyn MemoryTrait, base: u64, symbols: Option<&dyn SymbolLookup>) -> Result<TypeInfo, PeRttiError>` (`:1715`), `recover_types_from_memory_with(memory, base, symbols, options: &RecoverOptions) -> Result<TypeInfo, PeRttiError>` (`:1727`); what they name beyond the facade's `PeImage`, `SymbolLookup`, `TypeInfo`, `MemoryTrait`: `RecoverOptions` (`:1477`; `#[non_exhaustive]`, a private probe field; `new()`, `with_cancel(CancelProbe)`, `pub known_cxxabi_vtables: Vec<(String, u64)>`, `pub scan_code_sections: bool`) and `PeRttiError::{Headers { reason }, UnsupportedMachine { machine }, SectionUnreadable { section, rva, reason }, TooManyClasses { count, cap }, TooManyVTables { count, cap }, Cancelled}` (`:1562`, `#[non_exhaustive]`). The types come out without a `FunctionMap` being built; `TypeInfo`'s payload types (`Class`, `VTable`, …) stay outside the facade as before — you read their fields through `TypeInfo` without naming them. **R15:** `function_map::pdata_start(code: &[u8], begin: u32, end: u32, is_64_bit: bool) -> PdataStart` (`rdex/src/function_map/discovery.rs:261`, re-exported at `rdex::function_map`), with `limits::MAX_PDATA_FILLER_RUN: u32 = 64` (`rdex/src/limits.rs:903`, fix round 1), the ceiling the rule reads the run to and the one your window is sized by and `PdataStart::{AtBegin, AfterFiller { start: u32, filler: u32 }, AllFiller}` (`:151`; `#[non_exhaustive]`, and so is `AfterFiller`: spell it `AfterFiller { start, .. }`). **This was the one visibility change:** the rule was `pub(super) fn pdata_start(&PeImage, begin, end, &mut Budget)`; its body now lives in one private function that both the public `pdata_start` and the map's budget-charging call run, so the map's answer and yours are one code path. Contract (on the function's doc): `code` is the image's bytes from RVA `begin` on (pass the whole entry `begin..end` or more; with fewer the image is taken to end where `code` ends); `AtBegin` — the function starts at `begin`; `AfterFiller { start, filler }` — `begin` opens `filler` bytes of `int3` that end on a 16-byte boundary more aligned than `begin` (read to at most `MAX_PDATA_FILLER_RUN` bytes), and the function starts at `start`, its extent still `begin..end`; `AllFiller` — `int3` (and any `nop`s after the run) end to end: no code, not listed unless a chained fragment is joined to it. Pure, allocation-free, total (no input panics). `PE0116` and the `$filler_` names follow the same answers, since they are the map's. **The one difference from the map:** the map charges the `nop` decode to the image's discovery budget and takes an entry it cannot pay for as code (`PE0115`); this function has no budget, so its worst case is linear in `end - begin` with no cap (an `int3` in front of a `nop` sled to `end`; a hostile table of such entries costs the sum of their lengths). **Keep your window:** pass the entry's first bytes, at least `MAX_PDATA_FILLER_RUN + 1` of them (your 256 is fine), which caps the decode at the window. Pinned against `FunctionMap`'s own starts on every `.pdata` primary of the 25 x64 images of the R1 corpus (194,000 primaries, every one `AtBegin` on this host), a fixture with four entries (one `AtBegin`, one `AfterFiller`, and two `AllFiller`: `int3` alone, and `int3` ×5 then `90`, `66 90`, which the `nop` scan finds — every build, fix round 1), and, in release builds, the host's Chromium image (`EdgeWebView` `msedge.dll` 153.0.4234.48: 819,063 at begin, 1,201 after filler, 4 all filler, no disagreement). With your window, this answers exactly what your `queries::pdata_start` answers (read, not run: `AtBegin` is your `Some(0)`, `AfterFiller { start, .. }` your `Some(start - begin)`, `AllFiller` your `None`, on every entry — an entry longer than the window that is filler end to end is code in both); call this with the same window and the copy goes, constants included (`MAX_PDATA_FILLER_RUN` is in the facade; your `FILLER_ALIGNMENT` is the rule's own and needs no copy). **R14.5:** `pe_image::ImageSource::{File, Dump, Disk, Mapped}` (`rdex/src/pe_image.rs:774`, `#[non_exhaustive]`), what `PeImage::source(&self) -> ImageSource` answers; `PeImage::with_source(self, ImageSource) -> Self` tags an image you rebuilt from a dump. **Checked before exposing:** `Flavor`, `DemangleError`, `LoadNote`, `PeRttiError`, `PdataStart` and `ImageSource` are `#[non_exhaustive]` (on the error enums and `LoadNote` that admits new variants, not a new field in a variant); `RecoverOptions` has a private field; `Demangled` needed a change, made as a declared break (version 11, the next row); `RelocationBlock` stays a plain struct of public fields **on purpose** — it is also the input of `pe_relocations::apply_relocations` and `apply_relocations_recording`, which callers build by hand (rdex's own relocation and never-panic tests do), and its three fields are the block as the format lays it out; `RelocationSource` stays an open trait **on purpose** — implementing it is how you hand the walk a dump's bytes — and a method added to it later comes with a default body or as a declared break. `ExportTable` stays exhaustive **on purpose**: `IMAGE_EXPORT_DIRECTORY` has exactly those three arrays. Not added: `relocation_blocks(&PeImage)` (`relocation_blocks_of(&image)` is the same), `apply_relocations*`, `AppliedSite`, `relocation_type_name`, `MAX_RELOCATION_BLOCKS` (you did not name them), the `anyhow` doors `recover_types` / `recover_types_from_memory`, and `demangle::{msvc, itanium, rust}` | nothing: additions only; import them from `rdex::facts` — `rdex_gap.rs`'s demangle line becomes `rdex::facts::any`, `relocs.rs::pointer_sites`'s walk can retire for `relocation_blocks_of_typed` (on a refusal, read `error.blocks`, then return the refusal), and `queries::pdata_start` with its constants can be deleted for `pdata_start` over your window |
| `rdex::demangle::Demangled { flavor, name }` — two `pub` fields, constructible with a struct literal outside rdex | **breaking, 2026-09-25, task FACADE3** (`rdex/semver-baseline.rev` moved to the commit's parent `9766d30`, `breaking:` line in the commit; `cargo semver-checks` reports exactly `struct_marked_non_exhaustive` on `Demangled`, at its two paths — `rdex::demangle` and `rdex::facts` — and nothing else, against `9766d30`; `rdex::facts` version 11, `~ demangle::Demangled`) — the same two `pub` fields, readable as before, and the struct is `#[non_exhaustive]` (`rdex/src/demangle/mod.rs:83`): it cannot be built or destructured without `..` outside rdex | only the demangler builds one, and that is what makes `flavor` the demangler that accepted `name`; a field the demangler knows (what a post-fix changed, say) can now be added without another break. Exposed through the facade in version 10, so the break comes before you name it | nothing (grep of VectRE `ab311b8`, 2026-09-25: no `Demangled` anywhere in `crates/`; `rdex_gap.rs` reads `.name` off `any`'s answer). A pattern on it spells `Demangled { name, .. }` |
| the pointer-table scan (`pointer_tables_with_diagnostics`, `pointer_tables_from_parsed`, `pointer_tables_from_parsed_with`, `pointer_tables_from_memory*`, `jump_tables_in*`) decoded **every** `.pdata` entry's whole range, so a sorted table whose entries overlap (`begin[i+1] < end[i]`) decoded the shared bytes once per entry — your fuzz `slow-unit-*` inputs, 245,768 bytes, 1,064 entries each to the end of a 0x30000 `.text`, 143 MB decoded, 2.6–3.9 s a call on either door; the only per-image bound was the absolute `MAX_DECODE_BYTES_PER_IMAGE` (256 MiB), above that | **2026-09-27, task R13 (your R13) and its fix rounds 1 to 3 — a changed answer under the same signatures on malformed input only, which `cargo semver-checks` cannot see, plus two additive items outside the facade: no baseline move, no `breaking:` line, no facts version.** (1) An entry that begins inside an earlier one is decoded once. A **nested** entry (it ends inside the earlier one too — your fuzz shape) is decoded in the unit its "nested in, fragment of" path resolves to — the function that contains it, whose code past the nested end stays its own (task 6b's review M-1 rule), or, where a hostile table makes that path a cycle, one member of it (the smallest index), resolved for every entry by one linear walk with no step limit — with the chains on the path folded into that unit; a caller naming it gets that unit, on either door (the chain is resolved before the nesting on both). A unit whose ranges overlap is decoded as their union (fix round 3), so a byte is decoded once per distinct unit whose ranges cover it; several units cover it only through a nested entry that is a **fragment** whose chain resolves to a unit other than its container's (its primary lies outside that entry, or is nested in another), and its chain's unit decodes those bytes again, once per such distinct unit (folding it would move its primary's extent); the budget in (2) holds those repeats, named `PE0063`. On a **partial** overlap (it ends past the earlier one) the earlier entry is decoded only up to the later begin — every address from there is the later entry's by `RtlLookupFunctionEntry`'s rule and by `FunctionMap::function_containing` — and its jump tables carry that clipped extent (`FunctionExtent::Pdata`), while `FunctionMap` keeps the table's extent for that function: a join by extent differs there, a point lookup agrees. Each overlapping entry is named by the new **`rdex::diagnostics::PDATA_ENTRIES_OVERLAP` = `"PE0068"`** (`pdata-entries-overlap`, Degraded; the message says which case applies; the first 64 one by one, then one line with the exact count), and the rest of the table is read as it is. (2) Every door's decode budget is `min(MAX_DECODE_BYTES_PER_IMAGE, MAX_DECODE_BYTES_PER_IMAGE_BYTE × SizeOfImage)`, the new **`rdex::limits::MAX_DECODE_BYTES_PER_IMAGE_BYTE: u64 = 4`** (`rdex/src/limits.rs`; measured basis: decoded / `SizeOfImage` is at most 0.8071, `msedge.dll` 153.0.4234.48 with the absolute ceiling lifted; System32 `mshtml.dll` 0.7384, SysWOW64 `mshtml.dll` 0.7218 over function-map ranges). On a table without the repeat shape the `.pdata` doors decode each byte of a code section once, so the multiple binds on those repeats and on ranges a caller passes that are no `.pdata` entry (they may overlap): spent, the ranges after it are not decoded and `PE0063` names the multiple and the count. `PE0064`'s summary now states the bytes decoded and the budget they were charged to. **Measured, 2026-09-27:** on your fuzz shape (`rdex/tests/pointer_tables_budget_test.rs`, 1,064 entries, 221,184-byte image) 109,387,968 → 196,608 bytes decoded and 2.7–3.0 s → 6–10 ms release on all four doors; with every nested entry given a fragment, or made a fragment of a nested primary (1,000 each, 229,376-byte image), 784,416 bytes and `PE0063` before the fold → 196,608 after; with the outer entry a fragment of a nested one (a cycle), or behind a 70-link chain, 784,352 and 783,648–784,353 bytes and `PE0063` before fix round 2 → 196,608 after, and a cycle through a whole table of 80,000 entries resolves in linear work; with every nested entry a fragment of one primary, the outer entry too or not, 784,368 bytes and `PE0063` before fix round 3 → 196,608 and 392,784 (the outer function's unit and the primary's) after; on System32 and SysWOW64 `mshtml.dll` and `msedge.dll` the tables and diagnostics (the new summary clause aside) are identical digest for digest before and after, default features and `--no-default-features --features serde`, file and memory doors (`rdex/tests/pointer_tables_decode_digest.rs`); none of those images has an overlapping entry | nothing: `seeds::disjoint_functions` may stay as your own guard or go — rdex now bounds every caller, including the empty-slice door and `pointer_tables_from_parsed` with the full table. A `PE0068` in the diagnostics is the named finding you now write yourself; `PE0063` naming `MAX_DECODE_BYTES_PER_IMAGE_BYTE` is the new refusal's wording |
| `rdex::clr_metadata` answered `""` for `#Strings` offset 0 without reading the heap; accepted a `#~` stream that lists an indirection table (`FieldPtr`, `MethodPtr`, `ParamPtr`, `EventPtr`, `PropertyPtr`) or `ENCMap`; refused the whole image (`BlobMalformed`) for a `#Blob` entry whose length is not a compressed integer or that sits at the heap's end; `read_interop` refused the whole read for one `Constant` value past `#Blob` or one `ImplMap.ImportName` past `#Strings`, and answered an `ImplMap` whose `ImportScope` is past the `ModuleRef` table as an import; one `ModuleRef` name past `#Strings` refused the whole interop read. Eight readers reserved memory from a count the file declares before checking the file holds it: the Guard CF function table (8 MB from a 28-byte input), the API set map (16 MB), the IAT rebuild (8 MB), the C++ EH tables (1 MB), and — found in fix round 1, once the structural guard read past each file's first `#[cfg(test)]` — the exception directory read from memory (16 MiB), the scope table (1 MiB) and the export address and name pointer tables (up to 4 MB). `rdex::demangle` let `cpp_demangle` 0.5.1 backtrack without bound (a 67-byte `_Z` name: 1.5 s and 12 MB in a release build), and answered an MSVC string escape `?$XY` whose digit is below `A` with "the demangler panicked" in a debug build and a wrong byte in a release build | offset 0 is read like any offset; `ClrMetadataError::TableNotAllowedInCompressedStream { table }` (`PE0100`, `CLR_METADATA_MALFORMED`) refuses those tables in `#~` (`ENCLog` stays allowed); such a blob is the empty blob; `InteropDeparture::{ImportScopeOutOfRange, ImportNameNotInHeap, ConstantValueNotInHeap}`, `ConstantRow::value_not_in_heap: Option<u32>` and `AttrError::ValueNotInHeap` — the row withheld or its value refused, every other row kept. The eight readers reserve at most what the bytes present can hold (the tables read a page at a time); their answers are unchanged. Fix round 1 (review M2): `InteropDeparture::{ModuleRefNameNotInHeap, ImportModuleNameNotInHeap}` and `ModuleRefRow::name_not_in_heap: Option<u32>` — the `ModuleRef` row kept with no name, each import from it withheld; and `PE0060` names at most eight ranges of a function's extent, then how many more and the span they lie in (a function of 2,136 fragments had given 16 KB a message); fix round 2: a unit's `.pdata` extent is built once and shared by its dispatch sites, not cloned per site (6.2 MB for a 90 KB image before; answers unchanged). `cpp_demangle` is vendored as `rdex-cpp-demangle` (`vendor/cpp_demangle`, library name unchanged) with a parse step budget — `STEPS_PER_BYTE` (64) per byte of the name plus `STEPS_BASE` (4,096), over three times what any of 7,063 real `_Z` names took — and a name past it is `DemangleError::Rejected` ("the parse took more steps than its budget"); the vendored `msvc-demangler` refuses such an escape by name. Fix round 1: `cpp_demangle`'s print has a visit budget too (`VISITS_PER_BYTE` 4, `VISITS_BASE` 4,096), and both vendored crates are their crates.io release plus a committed `rdex.patch`, held to it by an xtask test and to the release's output on a real-name corpus | **additive and changed answers, 2026-09-27, task FUZZ — no baseline move (every type touched is `#[non_exhaustive]`), no facts version.** Each is a disagreement with `System.Reflection.Metadata` or a memory bound that the `clr_metadata`, `pointer_tables` and `demangle` fuzz targets found (`rdex/fuzz/`, `cargo xtask fuzz`) — the API set, IAT and C++ EH reservations by the review of every declared-count reservation that followed, now the xtask guard `no_rdex_reader_reserves_from_a_count_the_file_declares`; each fuzz input is committed under `rdex/tests/fuzz_regressions/` and replayed by `cargo test -p rdex --test fuzz_regressions` — which, since fix round 1, also asserts each `clr_metadata` finding's changed answer without the host (`each_clr_metadata_finding_keeps_its_fix_without_the_host`) — and the whole saved clr corpus replays against SRM with no unnamed disagreement. **Open, named, not in this task:** FUZZ-F1 (closed 2026-09-28, the next row) — three buffers are still sized by `SizeOfImage` (at most `MAX_IMAGE_SIZE`, 1 GiB) rather than by bytes present (`PeImage::load`, `from_pages`, the RTTI scan's module view; recorded in the guard as not bounded by bytes present); FUZZ-F2 — each public `JumpSite` of `pointer_tables` carries its function's whole `.pdata` range list, so S sites in a function of R fragments hold S×R ranges with no cap (the per-site copy inside the scan is shared since fix round 2; the public answer needs a declared change or an image-wide cap with a named diagnostic) | nothing required. A caller matching `InteropDeparture` or `AttrError` exhaustively already has a wildcard (`#[non_exhaustive]`); an image that `rdex` read with a `#~` `FieldPtr` is now refused as SRM refuses it |
| `rdex::pe_image::PeImage::image(&self) -> &[u8]`: one flat buffer of `SizeOfImage` bytes, a number the file declares (up to `MAX_IMAGE_SIZE`, 1 GiB); `PeImage` implemented `pe_relocations::RelocationSource` over it | **breaking, 2026-09-28, task FUZZ-F1** (`rdex/semver-baseline.rev` moved to the commit's parent, `breaking:` line in the commit; facts version 12). `PeImage::image(&self) -> &SparseImage` (`rdex::sparse_image::SparseImage`, re-exported at `rdex::pe_image::SparseImage` and `rdex::facts::SparseImage`): the image's address space with only its present bytes stored — the headers, each section's raw data as the loader copies it, the few bytes a relocation or the `/GS` cookie writes into zero fill — every other byte reading as zero. Doors (as fix round 1 of the task left them — this row was written before it): `len()` (still `SizeOfImage`). **`PeImage` is a `rdex::facts::ByteSource`**, in RVAs: `chunks(at, len)` walks any range as `Chunk::Held(bytes)` (borrowed), `Chunk::Zero(n)` (committed zero fill: a section's tail past its raw data, the header page past `SizeOfHeaders`), `Chunk::Unmapped(n)` (space no header and no section claims: the host reserves it and a read faults, or refuses the image outright — measured, `loader_parity_oracle.rs` leg 5), `Chunk::Truncated(n)` (raw data a leniently loaded file is too short to hold, which the host refuses to map) and `Chunk::Absent(n)` (a memory that holds nothing there — a dump's hole, through `ModuleBytes` and, since fix round 2, through a `PeImage` read back out of that dump with `from_mapped_memory`, which keeps the ranges it could not read and never answers them `Zero`). `Chunk` is `#[non_exhaustive]` since fix round 2 (still version 12): end a match on it with an arm for a piece you do not know, treated as bytes you do not have; `chunks_with(at, len, &probe)` is the same walk asking an R8 `CancelProbe` before every chunk, a held chunk at most `CANCEL_CHUNK` (1 MiB); `read_into(at, &mut buf) -> Result<(), SliceGap>` copies a window the caller bounds, zero fill as zeros, and says where and why it stopped otherwise; `slice(at, len) -> Result<&[u8], SliceGap>` borrows when one held piece holds the whole range, and otherwise names the first byte that is not and its `GapKind` (`Zero`, `Split` where the next held piece begins, `Unmapped`, `Truncated`, `Absent`, `Unlent`, `End`, and since fix round 2 `Relocated`: a word written after the load — a relocation site of an image loaded away from its preferred base — which `chunks` and `read_into` apply and `slice` does not lend; `gap.at` is where the borrowable bytes end). `ModuleBytes::of(memory, base)` is the same trait over a module in any `MemoryTrait` — a dump — read through `MemoryTrait::stretch_at`. On the `SparseImage` itself: `read_u16/u32/u64(rva)`, `read_array::<N>(rva)`, `get(range) -> Option<Cow<[u8]>>` (borrowed when it can be, assembled otherwise — for ranges the caller bounds), `runs(range)` / `extents()` / `stretches(range)` (the present bytes), `view_at(rva)` (the longest borrowed view, what a `MemoryRegionRef` is built from), `stretch_at(rva)`, `bytes_present()`, and `to_flat() -> Vec<u8>`, the old flat buffer at its old cost, by name. Sections that map one raw range of the file share one copy of it (fix round 1, addendum 3: 65,535 sections over 12 KiB of a 2.6 MB file held 815,583,691 B at the load's peak, now 11,350,515 B), and so do the pages `from_mapped_memory` and type recovery from memory read (fix round 2: 1.63 and 2.45 GB for that input, now 36.6 and 40.0 MB). Their **memory** follows the file; their **CPU** is linear in the address space the sections map, capped at 1 GiB — **not** in the file's size: those doors read or scan every mapped byte, and aliasing sections make that space up to about 6,400 times the file (the fuzz oracle charges them so, `fuzz_oracles::image::cpu_unit`; a declared 1 GiB is bounded by the cap and by R8's cancellation). A moved image (`load_at`) keeps its relocation sites as a sorted table of written words, twelve bytes a word, and never splits the runs it shares (fix round 2: moving `SysWOW64\mshtml.dll` took 54.7 MB and cut its runs at every site; now 31.1 MB, 7 runs and 407,107 words for 468,472 sites; a hostile 1.5 MB file with 516,096 sites over shared sections, 92.5 MB, now 18.1 MB). `==` compares address spaces. `PeImage` is no longer a `RelocationSource` (its bytes are not one slice); `pe_relocations::relocation_blocks_typed(&PeImage)` (in the facade) is the typed walk for it, `relocation_blocks(&PeImage)` the `anyhow` one, both reading the directory through the image. `ImageMemory::find_region` answers the run (or zero fill) from the address asked, not the whole image. And an image whose `base + SizeOfImage` runs past the address space is refused (`PeLoadError::HeaderGeometry`, every policy): the pe_image fuzz oracle found one (`ImageBase` 0xffff_ffff_ffff_ff7f) that the lenient load mapped and that overflowed a region's end, then the RTTI scan's addresses. **Round 1 (same task, same facts version 12, no second break):** every walk that followed the declared size now follows the bytes present. `remu64::memory::MemoryTrait::stretch_at` (additive, defaulted to `Stretch::Unknown`; `OwnedMemory`, `CowMemory`, rdex's `ImageMemory`, `MinidumpMemory` answer it, the `Box`/`Rc`/`Arc` impls forward it) says what a memory knows without a read — absent, zero or held, to an end — and `from_mapped_memory` and type recovery from memory step over what is not there: a header declaring 1 GiB took seconds of page reads, now under 2 ms; the RTTI view's missing pages are ranges (one entry per page was 9.3 MiB). A `CowMemory<VmMemory>` over your dump answers through the `Arc<dyn>` forward; a backing of your own answers `Unknown` until you override it, and is then read a page at a time by `from_mapped_memory` and type recovery from memory (a page of reads per page, what was there before `stretch_at`); `ModuleBytes` over it lends nothing and copies a page at a time, and a page it cannot read whole is bisected for where its readable bytes begin or end — about a dozen reads, where fix round 2 made one a byte, 4,095 failed reads for an absent page — which assumes the backing maps whole pages, or a run that begins or ends inside one. Three readers stop reading zero fill entry by entry: the export names whose two table slots lie in the image's zero fill — each pointer 0 and ordinal index 0, the DOS header's `MZ` for slot 0, as the host answers it — are read once and counted after that (new `LoadNote::ExportNamesInZeroFill`, `PE1014`; no export or name changes), a Guard CF entry wholly in zero fill is not returned by `read_guard_table`, and a relocation block's entries in zero fill — `(ABSOLUTE, 0)`, the loader's no-op — are counted in a new `LoadNote::RelocationEntriesInZeroFill` (`PE1015`; since fix round 1 it carries `first_offset` and `last_offset`, the block offsets of the first and the last entry left out, because they need not be the block's tail — `entries[i]` is then not the entry at `8 + 2i`) rather than listed in `RelocationBlock::entries`, whose shape is unchanged (a `HIGHADJ`'s addend in zero fill is still listed, so a rebase writes the same bytes). `read_pe_exception_directory_from_memory` decodes the table as it reads it and keeps no entry past the first out of order (the pe_image fuzz run found 26 inputs of 1 to 2.5 KB whose table over zero fill held 12.6 to 33 MB); its answers and refusals are unchanged. The x86 call walk of `FunctionMap` keeps a bit per executable byte the image holds, not per byte of `SizeOfImage` (128 MiB for a PE32 declaring 1 GiB). For `vect-image`: a `RelocationBlock` walked over a `PeImage` may hold fewer than `(SizeOfBlock - 8) / 2` entries when a `PE1015` note says so — every one left out is an `ABSOLUTE` no-op, so `pointer_sites` is unaffected. **The loader's answers are unchanged** — not every answer: a SHA-256 over three loads (strict at the preferred base, strict rebased, lenient) of 12,099 files — System32 recursively, SysWOW64, EdgeCore, the coverage samples — each the section table, the header span and every section's bytes read back through `map_into`, the relocation sites and the load diagnostics, is equal before and after (`rdex/examples/image_digest.rs`, re-taken after fix round 1). That digest sees the loader and nothing downstream of it. **What does change:** on real dumps with holes, type recovery from memory names the pages a dump did not hold as **ranges** — one degraded `missing page` entry per range, not one per page — which is an answer a consumer of `recover_types_from_memory`'s diagnostics sees; `from_mapped_memory` no longer holds the zero pages of its header span past the section table (bytes unchanged; the chunk states are `Zero` there now, as `load`'s are — fix round 1, M9); and on hostile or damaged images only, the `PE1014` and `PE1015` notes and fewer Guard CF entries (so fewer `PE0018` notes) where a table runs into zero fill | a file of 1.5 KB declaring `SizeOfImage` = 1 GiB cost 1 GiB of commit charge to load, 2 GiB of commit **and working set** to read back out of memory (`from_mapped_memory`) and 3 GiB to recover types from memory — measured on this host (`rdex/benches/image_memory.rs`, `.recorded`), found by the review of task FUZZ. Legitimate images put `SizeOfImage` up to 227 times their bytes present on this host (`vfcuzz.dll`), so no rule of the shape "declared ≤ k × present" could refuse one without refusing the other: the storage had to follow the bytes present. After: 34,613 B, 169,397 B and 235,322 B for the same inputs (`rdex/tests/fuzz_regressions/pe_image/`, replayed by `cargo test -p rdex --test fuzz_regressions`) | Per use, from a read-only grep of VectRE's `crates/` for `bytes_at`, `.image()`, `strings`, `PageMap`, `pointer_sites` and `relocation_blocks` (2026-09-28). Import `rdex::facts::ByteSource`; offsets are RVAs. **(1) `Image::bytes_at` for a PE** (`vect-image/src/pe.rs:757`, which answered `&image[start..end]`) → `pe.slice(rva, len)` where the caller wants a few bytes borrowed — the decoders' windows and the pointer reads (`vect-analysis`'s `code.bytes_at(addr, n)` callers, `vect-db/src/listing_query.rs:93`, `census_query.rs:108`, `data_query.rs:65`, `search.rs:539`/`639`, `oracle.rs:129`, `layout_query.rs:152`/`390`, `vect-ui/src/chunk_build.rs:440`/`470`/`492`/`521`/`540`/`557`). A window that runs from raw data into zero fill is `Err(SliceGap { kind: Zero, .. })` where the flat buffer answered the zeros: a caller that wants them — an instruction whose last bytes are zero fill, a pointer half in `.bss` — reads `read_into` a buffer of the window's size, which answers zero fill as zeros and refuses only `Unmapped`, `Truncated` and `Absent`. A window over a word written after the load is `Err(SliceGap { kind: Relocated, .. })`: `read_into` it, which reads the written value. Such words are a moved image's relocation sites, and also — on any image — the header fields the loader rewrote (`ImageBase` for a module read back from memory, a section's raw pointer it zeroed) and, under `PeProcess`, the `/GS` cookie: expect `Relocated` wherever the image's bytes differ from the file's, never only on a moved image. A write that changes nothing stores nothing (fix round 3), so an unmoved image's untouched headers lend as one slice. **(2) The section-wide scans**, which asked `bytes_at(section.start, whole length)` and so got `None` (or, before, the whole extent): `strings` (`vect-db/src/image_query.rs:56`), the pointer-slot fallback (`layout_query.rs:132`), the byte search (`search.rs:616`), the chunk builder's ranges (`chunk_build.rs:146`/`171`) → `pe.chunks(section_rva, section_len)`, or `pe.chunks_with(.., &probe)` where the scan has a probe (`search.rs` checks `opts.check()` every MiB; a held chunk of `chunks_with` is at most 1 MiB): scan `Held(bytes)` as before; `Zero(n)` is n zero bytes (a string or pattern ends there, a pointer slot there is 0); `Unmapped`/`Truncated` are bytes the image does not have. Two touching held pieces (the end of `.text` and the start of `.rdata`) are two chunks: carry the scan's state across them, as the flat buffer did implicitly — the proof in `rdex/tests/pe_image_test.rs` (`a_strings_scan_over_whole_sections_through_chunks_finds_what_the_flat_image_holds`) does, and finds exactly the flat scan's strings on the fixtures, `kernelbase.dll` and `ntdll.dll`. `.pdata` filler (`queries.rs:251`) reads at most `PDATA_START_WINDOW` bytes: `read_into` a buffer that size. **(3) `PageMap::build`** (`vect-db/src/pages.rs:131`), which probes `bytes_at(start, core + halo)` for the longest window of each 4 KiB page and keeps `Repr::Shared` pointing into the image → per page, `pe.slice(start, core + halo)`: `Ok` keeps the page `Shared`; `Err(gap)` says where the borrowable bytes end (`gap.at`), so shorten the halo to `gap.at - start` or own the page (`read_into`, zero fill as zeros). **Where the image's bytes differ from the file's** — every relocation site of an image loaded away from its preferred base (`load_at`, or a module read back with `from_mapped_memory_moved`), and on any image the header fields the loader rewrote and, under `PeProcess`, the `/GS` cookie's word — a page that holds such a word answers `Err(SliceGap { kind: Relocated, .. })` at the first one: own that page with `read_into`, which applies them; a page without one stays `Shared` — `chunk_build.rs:251`/`258`'s binary search for the readable length is the same single call. The proof in `pe_image_test.rs` (`a_page_map_through_chunks_covers_every_page_once_with_its_state`) builds every page's state — held, zero, unmapped — from one `chunks` walk of the image, checks it against the section table and the stored runs, and reads every held or zero page through `read_into` as the flat image does (an unmapped one refuses), on a fixture and on `kernelbase.dll`. **(4) `relocs::pointer_sites`** (`vect-image/src/relocs.rs:80`) takes the blocks from `rdex::facts::relocation_blocks_typed(pe)` instead of `relocation_blocks_of_typed(pe)`; a block may list fewer than `(SizeOfBlock - 8) / 2` entries when a `PE1015` note says so, and every one left out is an `ABSOLUTE` no-op, so the sites are unchanged. **(5)** `pe.image().len()` (`pe.rs:571`, `745`) is unchanged. **(6)** Tests that took `pe.image().to_vec()` take `pe.image().to_flat()`. **(7)** A dump module (`Inner::Dump`, `minidump.rs:249`) is unchanged; `ModuleBytes::of(memory, base)` is the same `ByteSource` over it, for one code path over both, and a page the dump did not capture is `Chunk::Absent` / `GapKind::Absent` through it and through `PeImage::from_mapped_memory` of the same module alike (fix round 2; the two agree byte for byte, `pe_image_test.rs`, `a_dumps_hole_is_absent_through_the_image_and_through_the_memory`). A raw page of all zeros is `Held` from `load` and `Zero` read back from memory; the bytes are the same. Fix round 5 (2026-09-29), the same version, nothing added to the facade: `RelocationRefusal::SitesPastFile { limit }` — a strict load refuses when the relocation walk would list more entries than half the file's bytes (half the bytes a mapped image holds); under `DirectoryPolicy::Lenient` the walk stops there, applies what it listed, and records `PE0134` (`relocation-sites-capped`). A page read back out of memory coalesces a claim that spans more than two pieces of the file mirror into one run. Pin `FACTS_VERSION == 12` |
| `rdex::pe_exports::PeExport { ordinal, name, target }`: one name per address-table slot, the **last** name-table entry naming it — a slot named by several entries kept one and dropped the rest, so a lookup by any other name found nothing (your R25 item 3: the hostile fixture kept `MZ` and lost `parse_header`) | **breaking, 2026-09-29, task R25** (`rdex/semver-baseline.rev` moved to the commit's parent, `breaking:` line in the commit; facts version 14, after DEMANGLE-SIG's additive 13). `PeExport { ordinal, name, aliases, target }`, `#[non_exhaustive]`: `name` is the **first** name in name-table order (for a sorted table, the one a lookup meets first), `aliases: Vec<String>` every later one in table order, never repeating `name`'s entry, empty when `name` is `None`. A name-table entry that repeats the one just before it — the same name pointer and the same ordinal index — is counted into one `PE1016` note (or `PE1014` at the tables' end) rather than listed again; the same name reached again by a non-adjacent entry stays an alias; `names()` iterates all of them, the primary first, and `is_named(&str)` asks whether one is. `GetProcAddress` answers the slot for every alias at both widths (`loader_parity_oracle.rs`, fixture `names_share_a_slot`, and `names_into_zero_fill`'s `Alpha`, which the reader used to drop); no shipped image on this host has two names on one slot (`dumpbin /exports` over System32 and SysWOW64, 2026-09-29), so a fixture is the measurement. Inside rdex every by-name lookup keys on `names()`: `PeSymbolizer::forwarder`, `resolve_forwarder`, type recovery's `__cxxabiv1` vtable names, and the function map lists the aliases in `Function::aliases`; the import rebuild names an IAT slot by the primary and lists the aliases with the other names at that RVA. Also additive (your R25 item 2): `rdex::facts::{read_pe_exports_with_notes, read_pe_exports_with_notes_typed, read_pe_exports_from_memory_with_notes, read_pe_exports_from_memory_with_notes_typed, read_pe_exports_with_diagnostics}` — every `LoadNote` the export walk takes (`PE1004`, `PE1005`, `PE1006`, `PE1007`, `PE1008`, `PE1010`, `PE1012`, `PE1013`, `PE1014`, and since R25.4 `PE1016`), each with `LoadNote::code()`, and from the diagnostics door each as a `Refusal` with its code, plus a `PE0016` per table read from a zeroed tail. And additive, no facts change (your R25 item 1): `PeInspect::load_refusal(&self) -> Option<&PeLoadError>` is `PeImage::load`'s own header check at the preferred base, run once by `from_bytes` over the bytes it described and kept (review of R25: it took a `file` again and answered for any bytes it was handed; `PeInspect` gained a private field for it, in version 14's break — build one only with `from_bytes`) — the same value and sentence `load` refuses with: `PE0005`, `PE0013` (the image's end past 2^64 among them), `PE0015`, `PE0003`, `PE0004`, in `load`'s order; `PeInspect::from_bytes` still describes such an image (its `anomalies` exist to say what is odd about it), and refuses a file that is not a PE with the loader's `PeLoadError` under the `anyhow`. **R25.4 (from task RTTI-CPU, same facts version 14, additive):** the export walk collapses every run of names that repeat the name before them — both slots in zero fill (pointer 0, ordinal index 0), or the same bytes again — not only the run that ends the tables: the run's first name is read once (one alias of its slot, not one a position) and the rest are counted in one new `LoadNote::ExportNamesRepeated { first_index, count }` (`PE1016`) a run, or in `PE1014` when the run ends the tables. The walk reads only the table bytes the image holds plus one name a run: 983,384 declared names over 12 KB mapped took 222–263 ms and 39.5 MB, now 0.14–0.30 ms; exports, names and notes over every System32 and SysWOW64 DLL are unchanged (a digest over 3,148 + 2,064 images, before and after). And `PeImage::load_lenient` keeps an export directory whose declared size runs past `SizeOfImage` (new `Note` `PE0135`, `export-size-past-image`), because the host answers every name and ordinal of such a file (measured, both widths): the file reader had answered no exports where the memory reader and the host answered them all; the strict `load` still refuses it (`PE0002`); the function map takes such a directory as data only for its 40 bytes (review of R25: the declared size had made everything above the directory data, and every relocated code pointer there was rejected), and the import and delay-import slots kept under `PE0017` likewise for their first descriptor | a lookup by an alias found nothing; a note the walk took could not be seen through the facade; the probe's copy of the loader's rule could drift | (1) Code that reads `e.name` keeps compiling and gets the primary name: the same value for a slot with one name, the first rather than the last for a slot with several. Name a function by `e.name` and show `e.aliases`; key every by-name lookup (search, symbol resolution, import binding) on `e.names()`. Code that builds a `PeExport` by struct literal no longer compiles outside rdex (VectRE has none, grep of `crates/`, 2026-09-29). (2) Route the export notes into `Image::diagnostics()` through `read_pe_exports_with_notes_typed` (or `_from_memory_with_notes_typed` for a dump module): `note.code()` is the PE code, `note.to_string()` the sentence; `read_pe_exports_with_diagnostics` gives the same as `Refusal`s plus `PE0016`. (3) In `vect-ui/src/sample_probe.rs`, replace the copy of the rule with `if let Some(refusal) = info.load_refusal() { return Err(refusal.to_string()) }`. **Read at least `SizeOfHeaders` bytes into `head`**: `headers_end` stops at the end of the section table, and a head that ends before `SizeOfHeaders` (a file whose headers pass 4 KiB) is answered as a file truncated inside its headers, which is what the same bytes as a file would be. Pin `FACTS_VERSION == 14` |
| `rdex::demangle::msvc` (and through it `demangle::any`, `ResolvedSymbol::demangled`, the MSVC class names of type recovery, `FunctionMap`'s `VtableSlot`/vftable class names) rendered with the vendored `msvc-demangler` 0.11.0 (`rdex-msvc-demangler`): `,` between arguments, `> >`, `* x`, but `scalar deleting destructor`, `uint64_t` for `unsigned __int64`, `` `string' ``; wrong in meaning on 9.98% of the 1,216,027 names dbghelp answers (83,129 adjustor thunks printed without their offset, so distinct functions shared a name) and refusing 10.06%; `__unaligned`/`__restrict` descriptors refused with `PE0040` | **same signatures, different answers — wave 6 task DEMANGLE-UNDNAME (phase B 2026-09-28, phase C 2026-09-29).** The MSVC demangler is `rdex-undname` 0.1.0 (`vendor/undname`), a hard fork of undname 2.1.2 (LLVM's `MicrosoftDemangle`, synced to `llvmorg-23.1.2`), in its default style `undname::OutputStyle::Dbghelp`: **`UnDecorateSymbolName(UNDNAME_COMPLETE)`'s text exactly, without its ` __ptr64` tokens** — `,` between arguments, `> >`, `int * x`, `` `scalar deleting destructor' ``, `[thunk]:public:`, `` `string' ``. Over DEMANGLE-EVAL's 1,221,711-name corpus: 1,215,600 of the 1,216,027 names dbghelp answers are its text exactly (99.965%), `.?A` descriptors 132,616 of 132,620; the 283 that differ and the 144 rdex refuses are named in `docs/demangle-eval-2026-09.md` with who is right (the largest class, 243 names, is dbghelp's error: it reads a pointer variable's trailing pointee cv as the variable's own, `int const * const p1` for `const int* p1`; cl.exe witnesses rdex's reading). **Against msvc-demangler's output, 402,885 of the 1,221,711 names change (33.0%)**: 35.9% of the `?` symbols, **9.7% of the `.?A` class-name strings** (`docs/demangle-eval-2026-09.md`, "phase C"). `__unaligned`/`__restrict` descriptors now render (`struct _ITEMIDLIST __unaligned *`) instead of `PE0040`. `DemangleError`'s variants are unchanged; the text of `Rejected { reason }` is the new crate's (`depth limit`, …) | the old crate was wrong in meaning on one name in ten and could not be fixed from outside (docs/demangle-eval-2026-09.md); the fork agrees with dbghelp on meaning except where dbghelp is wrong (272 names, compiler-witnessed where tested) and bounds every resource of a call itself; the dbghelp style (phase C) makes that agreement textual, so a key regenerated now matches what WinDbg and dumpbin print and does not move again for spelling | **regenerate once anything keyed on demangled MSVC text**: sigdb keys or fingerprints derived from demangled names, `FunctionMap::fingerprint` values of images with MSVC RTTI (the class names are part of the facts it hashes), cached class names, golden files of listings. Stores keyed on the **mangled** name are unaffected. No `rdex` or `remu64` item changed: `rdex/semver-baseline.rev` does not move, `FACTS_VERSION` stays 11 (no facade type changed). `rdex-undname` is not in the `api` step's `API_PACKAGES`: it has no published baseline yet, and rdex exposes none of its types; it is added after its first publish (§5). Phase B's LLVM spelling (68.2% of names changed against msvc-demangler) was never pushed; this row replaces it |
| — (rdex answered a demangled MSVC name as text only: `demangle::msvc`/`any` → `String`; a signature key had to be the rendered text, which moved when a spelling did — the row above) | **additive, 2026-09-29, wave 6 task DEMANGLE-SIG (your stage CS request of 2026-09-28)** — `rdex::facts` version 13, +31 items, nothing re-typed. **The door:** `demangle::msvc_structured(name: &str) -> Result<MsvcStructured, DemangleError>` (`rdex/src/demangle/mod.rs:370`), the same errors as `msvc`; `MsvcStructured { pub name: String, pub structure: Result<MsvcSymbol, StructureRefusal> }` (`msvc_signature.rs:39`), `name` byte for byte what `demangle::msvc` answers. **The value** (`rdex::demangle::msvc_signature`, every type `#[non_exhaustive]`, `Clone, Debug, PartialEq, Eq, Hash`, serde behind `serde`): `MsvcSymbol::{Function(MsvcFunction), Variable(MsvcVariable)}` with `node_count(&self) -> usize` and `Display`; `MsvcFunction { name: MsvcName, class: FunctionClass, signature: FunctionType }` with `this_class(&self) -> Option<MsvcName>` (the enclosing class of a member function, static ones included; a method, because a field would repeat the scope once per local-scope nesting); `FunctionClass { member: Option<Member>, extern_c: bool, far: bool, thunk: Option<Thunk> }`, `Member { access: Access, kind: MemberKind }`, `MemberKind::{Instance, Static, Virtual}`, `Access::{Public, Protected, Private}`, `Thunk::{Adjustor { this_offset: u32 }, Vtordisp { vtordisp_offset: i32, this_offset: u32 }, VtordispEx { vbptr_offset: i32, vbase_offset: i32, vtordisp_offset: i32, this_offset: u32 }}`; `FunctionType { calling_convention: CallingConvention, return_type: Option<MsvcType> /* None: constructor, destructor */, parameters: Vec<MsvcType> /* empty: (void), or (...) when variadic */, variadic: bool, noexcept: bool, this_qualifiers: Qualifiers, ref_qualifier: Option<RefQualifier> }`; `CallingConvention::{Cdecl, Pascal, Thiscall, Stdcall, Fastcall, Clrcall, Eabi, Vectorcall, Swift, SwiftAsync}`; `MsvcVariable { name: MsvcName, storage: StorageClass, ty: MsvcType }`, `StorageClass::{Global, FunctionLocalStatic, StaticMember(Access)}`. **Types are a tree, not strings:** `MsvcType::{Builtin { kind: Builtin, qualifiers }, Class { kind: ClassKind, name: MsvcName, qualifiers }, Enum { name, qualifiers }, Pointer(Box<PointerType>), Array(Box<ArrayType>), Function(Box<FunctionType>)}`; `PointerType { kind: PointerKind /* Pointer, LvalueReference, RvalueReference */, qualifiers, member_of: Option<MsvcName>, pointee: MsvcType }`; `ArrayType { dimensions: Vec<u64>, qualifiers, element }`; `Qualifiers { is_const, is_volatile, is_restrict, is_unaligned, is_pointer64: bool }`; `MsvcName { components: Vec<NameComponent> }`, `NameComponent::{Identifier { name, template_arguments: Option<Vec<TemplateArgument>> }, AnonymousNamespace { key } /* the key the text drops */, LocalScope { scope: Box<MsvcSymbol>, index }, Operator { operator: Operator, .. }, LiteralOperator { suffix, .. }, Constructor { .. }, Destructor { .. }, Conversion { .. }}`; `TemplateArgument::{Type(MsvcType), Integer { value: u64, negative: bool }, Alias(MsvcName), Symbol { kind: SymbolArgumentKind, symbol: Option<Box<MsvcSymbol>>, offsets: Vec<i64> }}`. Each type node renders its own dbghelp-style text (`Display`: `int (__cdecl*)(int)`, `class std::vector<int,class std::allocator<int> >`). **Never partial without saying so:** `StructureRefusal::{NotAFunctionOrVariable { kind: SymbolKind }, Unmodelled { construct: Construct }, Limit { limit: LimitKind, reason }, TextMismatch { rendered }}`, `LimitKind::{Work, OutputStack, Other}`; a structure is returned only when its own rendering is exactly `name` (checked on every call). Over DEMANGLE-EVAL's 1,221,711 names: 891,353 structures (851,878 functions, 39,475 variables), 0 that do not render to their text; the refusals are vftables, string literals, `.?A` descriptors, RTTI and bare type names, MD5 names, vcall thunks, dynamic initializers (324,325 names, `NotAFunctionOrVariable`), and 1,367 `Unmodelled` (a template argument or local scope naming a non-function/variable symbol 1,056, an `auto` template argument's type the parser drops 245, `extern "C"` local scopes 58, custom types 8). **Checked against:** the PDB's own `LF_PROCEDURE`/`LF_MFUNCTION` records of 88,382 functions of five public PDBs with types (calling convention, parameter count and has-`this` 100%; class 99.93%, the 60 others a lambda or local class the PDB names inside its function, `…::__l8::X`); dbghelp's text on the 34,076 functions of the gate sample (34,068; the 8 are dbghelp's known misreadings); cl.exe's manglings of 12 function declarations. **Cost:** `msvc_structured` takes about 1.5 times `msvc`: over the corpus's 1,085,384 `?` names, one release build, 9 interleaved rounds, medians 3.84 s for the text alone, 3.85 s with the view handed over, 5.51 s with the structure built, 5.68 s with it checked against the text (the host was not idle; minima 3.51, 3.62, 4.88, 5.38 s). `msvc` itself is unchanged within noise (the fork before and after, 11 interleaved rounds: per-round median ratios 0.95 and 1.01). **Bounds:** the same parse and the same limits as the text; every node built is a step of the call's work budget and output-stack limit. | VectRE keys signatures by rendered text (row 71's recommendation was to regenerate them once); the text changes when a spelling does, the structure does not | **Key signatures on `MsvcFunction::key_bytes()`, not on `name` and not on serde output.** `key_bytes(&self) -> Vec<u8>` is rdex's canonical key: its encoding is documented byte for byte on the method (`rdex/src/demangle/msvc_signature.rs`, "The encoding, byte for byte"), carries its version in its first eight bytes (`"RSIG"` then `KEY_VERSION: u32`, now 1), and holds the fields that define a signature's identity and nothing else — the calling convention, the parameter and return types, variadic, the class of a member function, its member kind (free, instance, static, virtual), and the cv- and ref-qualifiers of `this`. Left out: the function's own name (key on it beside the bytes if you want it), access, `extern "C"`, `noexcept`, a thunk's adjustment (a thunk has its target's key), and the three fields the run-time text check cannot see (an anonymous namespace's key, `FunctionClass::far`, `Qualifiers::is_pointer64`: a 32-bit and a 64-bit build of one signature have one key). E.g. `let s = msvc_structured(m)?; if let Ok(MsvcSymbol::Function(f)) = &s.structure { store.insert(sha256(&f.key_bytes()), s.name.clone()); }`. Over DEMANGLE-EVAL's corpus the 851,878 function structures give 563,645 distinct keys, 213 bytes on average and at most 12,878 (at most 22 bytes per structure node, linear in it), about 1.8 µs a key in a release build on a busy host. The bytes of a key move only with `KEY_VERSION`: `tests/demangle_structure.rs` pins fixed names to fixed bytes at each version (`GOLDEN_KEYS`, written by hand from the documented grammar), and pins the shape of every type the key reads next to the version (`KEY_SHAPE`), so a field added to the value is decided for the key — and joins it only with a version bump — before the tests are green; every encoder destructures its type with every field named, so the same field does not compile until it is placed or named as left out. Keep the version with each stored key; keys of two versions are not comparable. **Do not key on serde output:** `Serialize` is for caching a value and is stable only within one `FACTS_VERSION` (every type is `#[non_exhaustive]`, and a field added in a later additive version changes the JSON), nor on `std::hash::Hash` (`DefaultHasher` is not stable across Rust releases). A `Err(StructureRefusal)` means "no structure", never "an empty one": key those on the text, or skip them. Additive only; `#[non_exhaustive]` on every type and on the struct-like variants of `MsvcType`, `Thunk`, `TemplateArgument` and `NameComponent`, so match with `..` and `_` and do not build them. |
| a lenient image's relocation walk (`pe_relocations::relocation_blocks_typed`, `relocation_blocks`) that stopped at the image's entry ceiling answered `Ok` with the blocks it kept and **no word** that it stopped; only the `diagnostics()` of a load that moved the image said `PE0134`. And a `HIGHADJ` ending its block took a slot for an addend it has no room for, so four entries under a ceiling of four were a false `SitesPastFile` (strict) or a false `PE0134` that dropped the dangling `HIGHADJ` (lenient) | **additive, 2026-09-29, task R26.1 and its fix round 1** — the same signatures, a different answer. The walk's notes end with `LoadNote::RelocationSitesCapped { limit, kept, omitted }`, `code()` `PE0134`, when it cut. It is a new variant of the `#[non_exhaustive]` enum and **the one `LoadNote` outside the `PE1xxx` catalogue**: `LoadNote::CODES.contains(&note.code())` is `false` for it, so that test asks "is this a loader leniency", **not** "is this a `LoadNote`". `Refusal::from(note)` is `Degraded`. A moved lenient load records it once in `diagnostics()`, never in `load_notes()`, and a `FunctionMap` over a cut image carries it in its diagnostics. A block's last-entry `HIGHADJ` now takes one slot, and the apply refuses it by name (`MalformedRelocations`). No facts version (no facade item), no baseline move | route the walk's notes as you route `PE1015`, by `code()` or `Refusal::from`; do not also copy a moved load's `PE0134` for the same walk; do not use `CODES` as a variant test |
| `DumpWithDiskImages::stretch_at` (what `MinidumpLoader::memory_with_disk_images()` answers) was `Held` on a captured range and **`Unknown`** everywhere else, so a stretch walk over a `MiniDumpNormal` module, whose header page is not captured, stopped at the module's base | **additive, 2026-09-29, task R26.3 and its fix round 1** — the same signature, a different answer: `Held { end }` where the dump or a disk image serves a read, `Absent { end }` where neither does, `end` the first of the next captured range, module boundary or served range; `Unknown` only where the dump's own view answers neither (nowhere today). `Absent` means **unreadable through this view**, not "nothing was mapped in the process": an uncaptured `.data` page or IAT is `Absent`, and so is every uncaptured byte of a module with no disk image. The image is loaded to answer, as a read would; `Ok(None)` and `Err` from the loader are both kept as "no image" for the view's life (`disk_image` says so), and `module_image_from_disk_with` says why a module has none. §1.1's row has the measured walk. No facts version, no baseline move | a stretch walk can step over holes on `Absent` and stop only on `Unknown`; `next_held_after` is no longer needed for this |
| `DumpWithDiskImages` searched each module's file once and kept only "an image or none": `Ok(None)` and `Err` alike became `None`, and why a module had no image was `module_image_from_disk_with`'s to say, which meant a **second** search. `DiskImageOptions` was not in the facade, and `DiskImageOptions::default()` (a derived `Default`) **left `_NT_SYMBOL_PATH` out**, so the options you could build searched less than the view (your R27) | **breaking, one item, 2026-10-01, task R27 and its fix round 1; facts version 15** (`rdex/semver-baseline.rev` moved to `22516bd`, `breaking:` line in the fix-round commit): `DiskImageOptions`'s fields `symbol_stores`, `use_nt_symbol_path`, `allow_any_recorded_path` are private as it enters the facade — build it with `new()`/`default()` and `store(dir)`, `nt_symbol_path(bool)`, `any_recorded_path(bool)`, which already existed (VectRE neither builds nor reads one, grep of `crates/` at `f9c63cc`, 2026-10-01). The rest is additive. The view keeps its one search's answer per module: `view.disk_image_outcome(module_base) -> Option<&DiskImageOutcome>` (`None` only for a base no listed module has; asking searches exactly as the first read inside the module would, and never twice — whichever of a read, `stretch_at`, `disk_image` or this asks first) and `view.disk_image_outcome_if_searched(module_base)`, which never searches and answers `NotSearchedYet` until something has. `DiskImageOutcome` (`#[non_exhaustive]`): `Found { path, identity_checked: IdentityCheck }` (`RsdsMatched`, `NoRsdsInDump`, `NoRsdsInFile`; stamp and size always matched); `NoFileMatches { searched, stores_not_searched }` (every path probed, in search order, at most `1 + 2 × MAX_SYMBOL_STORES`; nothing refused on the way); `Refused(DiskImageRefusal)` — the refusal that ended the search (`TooLarge`, `ChangedWhileRead`, `Unreadable`, `NotMappableAtBase`, `NotListed`), else the **first** refusal in search order (`RecordedPathRefused { path, shape: RecordedPathShape::{Unc, Device, Win32Device, NtObjectManager, Relative} }`, `FileNameUnusable`, `IdentityMismatch { path, why }`, `NotAnImage { path, error }`, and since fix round 1 `Unprobeable { path, error }`: the probe failed with anything but "not there" — access denied, a sharing violation — which used to read as no file; only `NotFound`, `NotADirectory` and `InvalidFilename` are no file now, and the search goes on past an unprobeable path); `NotSearchedYet`. The full trail of one search is still the `PE0070` sentence of `module_image_from_disk_with`. **Search parity:** the view's search is `module_image_from_disk_with(&m, &DiskImageOptions::default())`, and `DiskImageOptions::default()` is now `DiskImageOptions::new()` — `_NT_SYMBOL_PATH` included (same signature, different answer: the one behaviour change here). `module_image_from_disk_with`'s `Err` is now a `DiskImageRefusal` under the `anyhow` (`error.downcast_ref::<DiskImageRefusal>()`), with the sentence it always had. In the facade since version 15: `DumpWithDiskImages`, `DiskImageOutcome`, `DiskImageRefusal`, `IdentityCheck`, `RecordedPathShape`, `DiskImageOptions` (your R24's first part; its "served ranges per module" and "owning variant" are not in this task). Proven in `rdex/src/minidump_modules/outcome_tests.rs`: a synthetic dump of seven modules (found with `RSDS`, found by stamp and size, missing, another build, a UNC path, a corrupt file, a relative path) answers each outcome typed, and counts every filesystem probe the search makes — the view's probes do not grow past the first question of each module over three rounds of reads, stretches and queries, and equal the probes of `module_image_from_disk_with` with the default options, module for module. Fix round 1: the view resolves its stores (`_NT_SYMBOL_PATH` read once) when it is made, not once per module; a hostile module list with two modules at one base is one slot, the first in the list's order (the one `module_image_from_disk_with` checks against), so one base is never searched twice; tests count the view's searches (a search that probes nothing included), find an image in an `_NT_SYMBOL_PATH` store handed to the view, and ask from two threads at once (one search a module). `MinidumpMemory`, what `DumpWithDiskImages::dump` answers, joins the facade | drop the second search: read `disk_image_outcome(base)` off the view you already walk, `Found { path, .. }` for which file, `Refused`/`NoFileMatches` for why none; if you build options, `DiskImageOptions::default()` now searches what the view searches. build `DiskImageOptions` with its builders, not field access. Import the seven from `rdex::facts` and pin `FACTS_VERSION == 15` |
| — (rdex recovered classes, vtables and hierarchies, and no reader answered "which functions can this virtual call reach"; the P0 harness scored a set built outside rdex, every vtable of every derived class, exact on 36 of 68 witness sites) | **additive, 2026-09-29, task P4 of the C++ class-recovery plan (the facade you signed off on 2026-09-29, `docs/superpowers/plans/2026-09-29-class-recovery-p4-facade.md`, with its eight additions); fix round 1 on 2026-10-01 (see "Changed in fix round 1" at the end of this cell)** — `rdex::facts` version 16 (renumbered at merge: R27 took 15), +21 items, nothing re-typed. **The index** (`rdex/src/virtual_calls.rs`): `VirtualCallIndex` (private fields; `Debug, Clone`; `Send + Sync`, pinned by `rdex/tests/virtual_calls_send_test.rs`) — `VirtualCallIndex::build(types: &TypeInfo) -> VirtualCallIndex`, `build_many(modules: &[&TypeInfo]) -> VirtualCallIndex`, `builder<'a>() -> VirtualCallIndexBuilder<'a>`, `module_count(&self) -> usize`, `resolve(&self, query: &VirtualCallQuery) -> VirtualCallAnswer`, `resolve_all(&self, queries: &[VirtualCallQuery]) -> Vec<VirtualCallAnswer>`, `resolve_all_with(&self, queries: &[VirtualCallQuery], options: &ReadOptions) -> Result<Vec<VirtualCallAnswer>, Cancelled>` (answers in query order; R8's contract and options type, §7, where the facade sketch said `&dyn CancelProbe`). `VirtualCallIndexBuilder<'a>` (private fields; `Debug, Default`): `module(self, types: &'a TypeInfo) -> Self`, `module_with_code(self, types: &'a TypeInfo, code: SlotCode<'a>) -> Self`, `missing_module(self, name: impl Into<String>) -> Self`, **`whole_program(self) -> Self`**, `build(self) -> VirtualCallIndex`. `SlotCode<'a>` (private fields): `SlotCode::of_image(image: &'a PeImage) -> SlotCode<'a>` (the image's memory, its import table's names and its export table's names), `SlotCode::of_memory(memory: &'a dyn MemoryTrait, imports: impl IntoIterator<Item = (u64, String)>) -> SlotCode<'a>` (a dump module; the `(IAT slot VA, name)` pairs as you read them), `SlotCode::with_exports(self, names: impl IntoIterator<Item = String>) -> Self` (the module's exported names as you read them). **The question:** `VirtualCallQuery { pub receiver: Receiver, pub slot: SlotRef, pub xfg_hash: Option<u64> }` (`#[non_exhaustive]`; `VirtualCallQuery::new(receiver: Receiver, slot: SlotRef) -> Self`, `.with_xfg_hash(self, hash: u64) -> Self`); `Receiver::{Class(ClassKey), OneOf(Vec<ClassKey>), Unknown { limit: usize }}`; `SlotRef::{Primary { index: u32 }, AtVfptr { vfptr_offset: u32, index: u32 }}` (`vfptr_offset(self) -> u32`, `index(self) -> u32`). **The answer:** `VirtualCallAnswer { pub candidates: Vec<VirtualTarget>, pub completeness: Completeness, pub xfg: XfgNarrowing }` with `targets(&self) -> Vec<u64>` (the distinct targets of every candidate that has one, ascending: what a call can reach at any time, **including inside a constructor or destructor**, where the vptr points at an abstract base's own vtable; the sound set for a call graph) and `targets_after_construction(&self) -> Vec<u64>` (the same without abstract classes' own vtables: **not sound for a call inside a constructor or destructor**; ask for it only where the site is known to run outside them); `VirtualTarget { pub target: Option<u64>, pub slot_value: u64, pub module: usize, pub class: ClassId, pub vtable: VTableId, pub index: u32, pub kind: VirtualSlotKind, pub abstract_vtable: bool, pub tier: Tier, pub proof: Vec<ProofStep> }`, one per (module, class, vtable), sorted so; `VirtualSlotKind::{Function, Undecoded, PureCall, AdjustorThunk { this_delta: i64 }, VtordispThunk { vtordisp_offset: i32, this_delta: i64 }, Import { iat: u64, name: Option<String> }, Foreign}` (named `VirtualSlotKind` because `rtti::SlotKind` already names what a vtable *word* is; `target` is the function after a thunk or an incremental-link stub, `None` for `_purecall` and an import; an adjustor in front of `jmp [iat]` is an `Import`, its adjustment the import's to make); `Completeness::{Closed, Open { reasons: Vec<OpenReason> }}` (`is_closed(&self) -> bool`, `reasons(&self) -> &[OpenReason]`; the sketch's one `reason` is a list here, every reason that applies, each once); `OpenReason::{OpenWorld, MissingModules { names: Arc<[String]> }, ExportedClass { module: usize, classes: Vec<ClassId> }, SlotRunCut { module: usize, classes: Vec<ClassId> }, SlotBeyondStaticType { run_len: usize }, EmptyReceiverSet, UnknownReceiver { total: usize, truncated: bool }, ReceiverNotFound { key: String }, ReceiverUnreadable { reason: String }, ClassIdAcrossModules, NoRtti { modules: Vec<usize> }, IncompleteHierarchy { module: usize, classes: usize }, UnplacedSubobject { module: usize, classes: Vec<ClassId> }}` (`Display`; an echoed key or reason is cut to 160 characters, `MAX_ECHO`, and a key over `MAX_KEY_TEXT`, 4,096 bytes, is refused before the demangler sees it); `XfgNarrowing::{NotAsked, Unavailable}` (no reader of XFG hashes exists yet, plan P1: a hash you pass is reported unused, never silently dropped). **The key:** `ClassKey::{RttiName(String), MangledClass(String), Id(ClassId)}` (`persistable(&self) -> Option<PersistableClassKey>`; `From<PersistableClassKey>`); `PersistableClassKey::{RttiName(String), MangledClass(String)}`, with no `Id` variant, so an index-local id has no bytes by type (your addition 1), and with `key_bytes(&self) -> Result<Vec<u8>, ClassKeyRefusal>` and `class_name(&self) -> Result<MsvcName, ClassKeyRefusal>`; `ClassKeyRefusal::{NotMsvc { text }, NoStructure { text, reason }, NoClass { symbol }}`; `CLASS_KEY_VERSION: u32 = 1`. The encoding is documented byte for byte on `key_bytes`: `"RCLS" version:u32`, then DEMANGLE-SIG's `name` production (KEY_VERSION 1) of the class's canonical structure, then the anonymous namespaces' keys (count:u32, then each as length:u32 and UTF-8), so two classes in two translation units' anonymous namespaces are two keys, which DEMANGLE-SIG's signature key does not separate. The key is the **whole** name's: a name with bytes after the complete name (`.?AVFoo@@QAE@XZ`, `?f@Foo@@QAEXXZgarbage`) is refused (`NoStructure`), never keyed as `Foo`. The class keyword is left out: `.?AVFoo@@`, `.?AUFoo@@` and any mangled member of `Foo` give one key (tested on every class of the x86 and x64 exporting witness that has both an RTTI name and an exported member, on back-reference spellings, and on System32 and SysWOW64 `msvcp140.dll`, 1,041 pairs each). Golden bytes and a shape pin are in `rdex/tests/virtual_calls_test.rs`. `MangledClass` takes a mangled **member symbol** (`?Tick@AActor@@UAEXM@Z`), the class being its `this_class()`, not rendered text (a rendered name cannot be parsed back to a structure). Itanium names are looked up by their text and have no key bytes yet (`NotMsvc`). **The evidence** (`rdex::evidence`, the file `rdex/src/evidence.rs`, for every class-recovery phase to share): `Tier::{Proven, Inferred, Candidate, Observed { evidence: ObservedEvidence }}` (`name(&self) -> &'static str`, `Tier::observed(evidence) -> Tier`, `Display`); `ObservedEvidence::{Dump { name, digest, live_objects }, Emulation { run_id }}` (`ObservedEvidence::dump(name, digest, live_objects)`, `::emulation(run_id)`; nothing produces `Observed` yet: the dump census and emulation are later P4 evidence); `ProofStep::{ReceiverClass, RttiHierarchy { derived, base, offset: Option<i64> }, VtableSubobject, VtableSlot, ThunkFollowed, JumpStubFollowed, ImportStub, SubobjectUnresolved, AmbiguousVtable, SlotShapeOnly, XfgMatch, CfgValid, ObservedInDump, ExportName}` with `rule_id(&self) -> &'static str` (`receiver.class`, `rtti.hierarchy`, `vtable.subobject`, `vtable.slot`, `thunk.followed`, `stub.followed`, `import.stub`, `layout.unresolved`, `vtable.ambiguous`, `slot.shape_only`, `xfg.match`, `cfg.valid`, `observed.dump`, `export.name`; never renamed, pinned by the module's own unit test) and a `Display` sentence; `rtti::{ClassId, VTableId}` join the facade because a `VirtualTarget` names them. **What an answer promises:** every candidate's vtable really has the slot. `Closed` only when (1) the caller declared the index the whole program (`whole_program()`; otherwise every answer carries `OpenWorld`), (2) no module of the process is named missing, (3) no class in the answer is exported (`??_7` vftable or a member in a module's export table, known for a module added with its `SlotCode`: `ExportedClass`), (4) the receiver was found, (5) no module lacks RTTI for its own classes (a module whose RTTI is only the C++ runtime's, `type_info` and classes in `std::`, `stdext::` or `Concurrency::`, counts as lacking it: a `/GR-` build states exactly those, 61 `Concurrency::` classes with ConcRT under `/MT`, measured), (6) no module has a class whose bases RTTI does not state completely, (7) every derived class with vtables has one serving the receiver's subobject (`UnplacedSubobject`), with a run reaching the slot or ending at a stated header (`SlotRunCut`), and (8) the slot is inside the static type's own run (`SlotBeyondStaticType`, which also caps every tier at `Inferred`). What `Closed` cannot see: a `/GR-` program linked against a static library built `/GR` that is not the runtime, and a `/GR` module with a few `/GR-` translation units; their `/GR-` classes' vtables are invisible, and P2's RTTI-less vtables are what closes that. `Unknown { limit }` answers at most `limit`, always `Open` with the total, every candidate `Candidate`; `OneOf(vec![])` is `Open` with `EmptyReceiverSet`. Tiers: `Proven` for an RTTI-bound vtable of a class whose hierarchy is complete, placed by a resolved offset, the slot not past the static type's own run, and either inside that run or in a run that ends at the next header (the static type has no vtable of its own there, a `novtable` interface); `Inferred` otherwise; `Candidate` for a subobject the image does not place (every vtable of that class is taken, with `layout.unresolved`) and for an unknown receiver. **Measured** (`cargo xtask class-eval --witness`, the P4 sections of `rdex/tests/class_eval.recorded`): with the witness's own static types, every call site of every `/GR` build is contained and exact (68/68), mean set 1.74 targets; declared whole, the executable's 52 site answers are `Closed` and the exporting DLL's 16 are `Open` (`ExportedClass`); `vcall-closed-wrong`, a `Closed` answer missing a true target, is 0 of 52. The `/GR-` builds state no RTTI for the program's classes, so nothing is answered and nothing is `Closed`. Build is linear in its input; a query costs under a microsecond on Engine.dll-sized RTTI (`rdex/benches/virtual_calls.recorded`). **Changed in fix round 1 (2026-10-01; nothing was published, the facade items are the same 21):** `build`/`build_many`/`builder().build()` no longer answer `Closed` as if the modules were the whole program: `whole_program()` declares it, `OpenWorld` otherwise; `ExportedClass`, `SlotRunCut`, `SlotBeyondStaticType`, `EmptyReceiverSet` are new reasons; `MissingModules.names` is `Arc<[String]>`; `targets()` is now the sound set and the old narrowing is `targets_after_construction()`; `RttiHierarchy.offset` is `Option<i64>`; `ProofStep::JumpStubFollowed` is new; `SlotCode::with_exports` is new; the evidence file moved to `rdex/src/evidence.rs` (the path `rdex::evidence` is unchanged); a name with trailing bytes has no key | the query you asked for, with the states the facade keeps apart | (1) Import from `rdex::facts` and pin `FACTS_VERSION` at what the merge publishes. (2) Build once per image, or once per process with `builder().module_with_code(..)` for each module you hold, `.missing_module(name)` for each loaded module you do not, and `.whole_program()` only when the modules plus the missing ones are every module the process loads; share it through an `Arc`. Without `whole_program()` every answer is `Open` (`OpenWorld`), which is the right answer for one DLL of a process. (3) Hand in a receiver as the RTTI name when your dataflow has one, else as a mangled member symbol; store `PersistableClassKey::key_bytes()`, never a `ClassKey::Id`. (4) Draw call-graph edges to `answer.targets()` (sound inside constructors and destructors); use `targets_after_construction()` only for a site you know runs outside them. Show `candidates` with `tier`, `kind` and `proof` (each step's `rule_id` and sentence) in the "why?" view; treat `Open` as a lower bound and show its reasons. (5) Pass your tab's probe to `resolve_all_with` for a batch |
| `rtti::recover_types*` found vtables through RTTI (and Itanium/Rust headers) only, and a slot run with no locator after it ran on while the words were code: past an MSVC vftable into the next object (`mfc140u.dll`: 266 slots too many against the PDB) | **additive, 2026-09-29, task P2 (class-recovery plan)** — one decode of the image's code (`RecoverOptions::skip_code_scan`, new public field, leaves it out) gives two things. A slot run now also ends where an instruction takes a word's address (a `lea`, an address immediate; a read through it does not count), a relocated data word points at it, or the export table names it: `VTableEnd::Referenced { at }` (new variant; the enum is `#[non_exhaustive]`). And `TypeInfo::rttiless: Vec<RttilessVTable>` (new field and type, with `VptrWrite`) lists every vtable found **without** RTTI — the `??_7` exports, and every head a function stores into an object with a run of code addresses behind it — none of them also in `vtables`. Each carries its slots, `ended_by`, its vptr writes (`at`, `function`, `this_offset: Some(k)` for a store to `this + k`), the classes the evidence binds it to by display name (a `??_7` name, a named constructor's last store; more than one is an ICF-shared table, `is_shared()`), and `subobject_offsets()`. `symbols` keeps every `??_7` name of a folded table and `for_bases` every base they give; `VptrWrite::function_guessed` marks a function start the scan guessed. Each record carries `tier` (`rdex::evidence::Tier`: `Proven` where a `??_7` name states it, `Inferred` where only stores found it) and `proof` (`Vec<ProofStep>`: `ExportName`, `SymbolName`, `VptrStore`, `ConstructorStore`; the last three are new `ProofStep` variants, rule ids `symbol.name`, `vptr.store`, `ctor.store`). A `TypeInfo` serialised before this change reads back with `rttiless` empty (`serde(default)`). No facade member added (the new types are reached through `TypeInfo`), so no facts version, no baseline move | read `TypeInfo::rttiless` beside `vtables` for a `/GR-` module; a class name there is a display name, not RTTI's `raw_name`; treat an empty `classes` as "a vtable of an unnamed class", never as no vtable |
| — (no reader listed a captured process's heap blocks; `winapi/heap.rs` is the heap rdex emulates for a guest, not a reader of a dump's; an object census could not tell a live object from a stale vptr in a freed block) | **additive, 2026-10-02, task K1 of the program-model kit (`docs/superpowers/plans/2026-10-01-program-model-kit.md`; the facade drafted in the K1 report for your sign-off, and revised in K1's fix round 1 on your conditions before version 17 was published)** — `rdex::facts` version 17, +24 items, nothing re-typed. **The door** (`rdex/src/dump_heap.rs`): `walk_dump_heaps(loader: &MinidumpLoader<'_>, options: &HeapWalkOptions) -> Result<DumpHeaps, Cancelled>` — every heap of both worlds of the process (a WOW64 dump's 32-bit and 64-bit heaps), eager, linear in the captured heap bytes, cancellable (§7). **Its options:** `HeapWalkOptions` (`new`, `with_cancel(CancelProbe)`, `with_limits(HeapWalkLimits)`, `From<&ReadOptions>`; owned, `'static + Send + Sync + Clone + Default`, the shape of `PointerTableOptions` and `RecoverOptions`) and `HeapWalkLimits` (`with_max_heaps`, `_segments`, `_list_nodes`, `_blocks`, `_list_search_bytes`, `_lfh_key_candidates`, each with its getter; the defaults are the `MAX_*` of `rdex::limits`). **The answer:** `DumpHeaps { pub heaps: Vec<Heap>, pub refusals: Vec<(HeapWidth, HeapRefusal)>, pub notes: Diagnostics }` (`notes`: `PE0167`, an accepted build at a revision the tables were not measured on, walked and named, K1 fix round 2; `Send + Sync`, pinned by a compile test; its lookup indexes are private, not serialised, and rebuilt when it is deserialised; `from_parts`). `place_at(&self, address: u64) -> HeapPlace<'_>`, `#[non_exhaustive]`: `Block(&Heap, &HeapBlock)`, `Gap(&Heap, &HeapGap)`, `RefusedHeap(&Heap, &HeapRefusal)`, `Outside`, in `O(log n)`, in that order of preference — a leaf block (busy, free, or internal but not a container), then a gap, then a container (an LFH or VS subsegment; an address in a VS subsegment's tail answers it), then a heap the walk could not finish (its last refusal about an address at or below this one, else its first; a heap refused before any segment was proven is its base address alone). `block_at(&self, address) -> Option<(&Heap, &HeapBlock)>` is the blocks-only shortcut. `blocks(&self)` is every block of every heap **in ascending address order across all heaps** (a container before the blocks it holds; equal addresses by heap, then block, index). **Overlap:** a walk's result has none — every segment, page segment, virtual block and large block is claimed once across the whole walk and a second claim is refused as `RangeOverlap` (`PE0166`; overlapping segments were `SegmentInvalid` until K1 fix round 2), so no two leaf blocks, gaps or heap extents overlap (the fuzz oracle holds every input to it); for a value built otherwise, each lookup answers the entry starting last at or before the address (ties: the later heap, then the later block), so a block hidden under an overlap is not found — tested. **Keying:** a heap is `(width, base)`; a block is its `address` (unique among leaf blocks of the whole dump, and a container never starts where a block it holds does); never key on `user_address`, which is `None` where the proof does not establish it. `Heap { pub base, pub width: HeapWidth, pub kind: HeapKind, pub front_end: FrontEnd, pub discovery: Discovery, pub layout: Option<LayoutFamily>, pub segments: Vec<HeapSegment>, pub blocks: Vec<HeapBlock> (ascending), pub gaps: Vec<HeapGap>, pub refusals: Vec<HeapRefusal>, pub crt_debug_blocks: Vec<CrtDebugBlock> }` with `block(address)` (the block starting there) and `crt_debug_block(&HeapBlock)`; `HeapSegment { pub base, pub first_block, pub end }` (an NT `_HEAP_SEGMENT` or a page segment; `[base, first_block)` is a `SegmentHeader` gap). `HeapBlock { pub address, pub user_address: Option<u64>, pub user_size: Option<u64>, pub block_size: u64, pub state: BlockState, pub origin: BlockOrigin, pub proof: BlockProof }` (`end()`, `contains()`, `is_container()`): `user_address`/`user_size` are `Some` exactly where the proof reads them from the allocator's own record **and** `HeapWalk` was measured to agree — `HeaderChecksum` busy and free (free: the bytes past the free-list links, as `HeapWalk` reports them), `LfhBitmap` busy and free, `VirtualAllocList`, `VsChunkHeader` busy, `PageRangeDescriptor` busy, `LargeAllocTree`, `SegmentLfhBitmap` busy — and `None` for every internal block and every free block of a segment heap (`HeapWalk` lists none; `HeapSummary` gives totals, not blocks); `block_size` is established by every proof (the header's size, the subsegment's stride decoded with a proven key and equal to its own `BlockSize`, the descriptor's units, the tree's pages, the virtual block's commit), held to `HeapWalk`'s `cbOverhead` by the oracle. `BlockState::{Busy, Free, Internal(InternalKind)}`, `InternalKind::{LfhSubsegment, VsSubsegment, Allocator, Marker}` (`is_container()`); `BlockOrigin::{Backend { segment }, Lfh { subsegment }, VirtualAlloc, Vs { subsegment }, PageRange { segment }, Large}`; `BlockProof::{HeaderChecksum, LfhBitmap, VirtualAllocList, VsChunkHeader, PageRangeDescriptor, LargeAllocTree, SegmentLfhBitmap}`; `HeapKind::{Nt, Segment, Unknown}` (`Unknown`: refused before its kind was read), `HeapWidth::{Bits32, Bits64}`, `FrontEnd::{None, Lfh, Other(u8), NotApplicable}`, `Discovery::{HeapList, ProcessHeap, SignatureScan}`, `LayoutFamily::{Nt26100, Segment26100}` (`name()`: `nt-10.0.26100`, `segment-10.0.26100`); `HeapGap { pub start, pub end, pub kind: HeapGapKind }`, `HeapGapKind::{SegmentHeader, Uncommitted, NotCaptured, FreePages, Unwalkable(HeapRefusalReason)}` (`code()`: an `Unwalkable` gap's reason's code, else `None`); `HeapRefusal { pub at: Option<u64>, pub reason: HeapRefusalReason }` (`code()`, `Display` with the code); `HeapRefusalReason`, 27 reasons, each with a stable `code()` — `PE0140`..`PE0166`, one per reason, registered in `rdex::diagnostics::REGISTRY` like the `LoadNote` codes, never renumbered — and its sentence: `UnknownLayout { major, minor, build, ntdll_timestamp: Option<u32> }` (the build no table is accepted for), `LimitReached { limit: HeapLimit, reached: u64 }` (`HeapLimit::name()` is the `rdex::limits` constant), `HeadInvalid`, `UnencodedHeap`, `NotCaptured`, `ZeroFilled`, `HeaderChecksum`, `ListBroken`, `RangeOverlap`, `LfhKeyNotProven`, `HeapKeyNotProven`, `UnsupportedHeapKind`, …; `CrtDebugBlock { pub block, pub user_address, pub user_size, pub block_use: CrtBlockUse, pub subtype, pub request, pub line }` is a refinement of one `HeapBlock`, never a second fact: `block` is that block's address, `DumpHeaps::block_of(&CrtDebugBlock)` and `Heap::block` find it, `Heap::crt_debug_block(&HeapBlock)` goes back; `CrtBlockUse::{Free, Normal, Crt, Ignore, Client}`. Every enum and every struct with public fields is `#[non_exhaustive]`. **States kept apart:** busy / free / internal; a block is reported only when the heap's metadata proved it, and everything else in a heap's segments is a gap with its reason: the segment's own header, uncommitted (the heap names it), not captured, free pages, or unwalkable with the reason; bytes a writer zero-filled are `ZeroFilled`. **What is captured:** the dump's memory list is the truth; every gap is split on it, so a `NotCaptured` gap is exactly bytes the dump lacks, and the captured rest of a stretch the walk lost its place in is `Unwalkable(NotCaptured)`; a block's body or an uncommitted range can also be uncaptured, so ask the memory list, not the gaps, whether a byte is in the dump. A heap on the heap manager's own list (`ntdll!RtlpProcessHeaps`, found without a PDB) is `HeapList`; on 10.0.26200 `PEB.ProcessHeaps` holds only the process heap. When a world's list is not captured (the 64-bit side of a dump written by a 32-bit writer) its process heap is `ProcessHeap` and a validated heap at a captured region start is `SignatureScan`: found, not proven live. The TEB is the first of the dump's threads whose TEB validates. LFH blocks freed but still on the segment heap's delay-free list are `Free` (HeapWalk does not list them either). **Layouts, and what is validated:** one table per width read from the PDBs of `ntdll` 10.0.26100.7920 (what Windows 11 25H2, OS build 26200, ships), used for a world only when the `ntdll` the dump lists for it is build 26100 by the version resource the dump recorded (major and minor are not compared: `dbghelp` records 6.2 for the same file), or, with no version recorded, one of the measured timestamps (a world whose own `ntdll` is not listed takes the other world's, else a record whose header is not captured, never one whose header names another machine such as ARM64; a revision other than 7920 is walked and noted, `PE0167`); and then for a heap only when its own head holds at those offsets (signature, self-pointers, segment signature, first block's checksum; else `HeadInvalid`). Any other build is `UnknownLayout` naming it, before a byte of its heaps is read as structure. That validates the build and the head; a field the head check does not read that moved within build 26100 would show as that part's refusal (each block, subsegment and chunk re-proves itself), and the host oracle's PDB check holds the tables to the host's revision each run. **Keys:** derived from the heaps themselves. The NT LFH key (`RtlpLFHKey`) is the key most subsegments yield when no other has as many **and it has at least two votes**; a key with one vote stands only when a subsegment walks whole under it, every block's `SubSegmentCode` holding (K1 fix round 2; it was a free slot carrying the bare mark `0x80`, which refused a fully busy subsegment); and every LFH block's `SubSegmentCode` must decode under it to the block's own offset in its subsegment (measured on every NT LFH block of the witnesses and both owner dumps). The segment heap's `HeapKey` is the plurality of at least two page segments, or one segment's with a VS subsegment that chains to its end; the segment LFH key is the one candidate every LFH subsegment, at least two, admits. Otherwise `LfhKeyNotProven` / `HeapKeyNotProven`, never a guess. An NT heap whose headers are not encoded is `UnencodedHeap` (no witness covers one). A 32-bit segment heap is `UnsupportedHeapKind`. **Measured** (`rdex/tests/heap_host_oracle.rs`, `RDEX_REQUIRE_HEAP_ORACLE`): a witness's own `HeapWalk`, block for block — address, program size, block size (`cbOverhead`), state — every heap `GetProcessHeaps` names on the heap list, no dump-level refusal for the leg's world, every block's fields held to its proof, 0 differences in six legs: x64 2,627 blocks, WOW64 x86 2,960 (32-bit writer), the x86 witness dumped by a 64-bit writer 2,973 (`load_native_view_of_wow64`, both worlds listed), x64 with the segment heap 2,156 (busy only), and with the debug CRT 2,774 and 3,071 blocks and 8 of 8 `malloc`/`calloc`/`_malloc_dbg` blocks refined per width; the offsets are held to this host's PDBs (63 fields x64, 39 x86). On the owner's two game dumps (counts only): 17 and 18 heaps (15 and 16 32-bit), 46,813 and 201,148 blocks, 6.9 ms and 24 ms per walk (release, median of 7), 0.04 and 0.07 ms per MiB of heap; the counts and every block category are the same before and after K1's fix round 1 | every heap block of a dump with its state and its proof, what each address is, the states P7 needs apart | (1) Import from `rdex::facts` and pin `FACTS_VERSION` at what the merge publishes. (2) Walk once per dump and keep the `DumpHeaps` (share it across threads); ask `place_at` (or `block_at`) for every vptr-shaped word; pass your tab's probe with `HeapWalkOptions::with_cancel`, and your own ceilings with `with_limits` if the defaults are too large for you. (3) Treat only `Busy` as a live allocation; show `Free` blocks' contents as stale; show `Internal`, gaps and refusals as what they are, never as free memory; read `user_address`/`user_size` only where they are `Some`. (4) Show `discovery` beside a heap: `SignatureScan` is found, not listed. (5) Show a refusal by its `code()` and sentence; `UnknownLayout` names the `ntdll` build to ask rdex for |
| `MinidumpLoader::peb_address()` read `TEB.ProcessEnvironmentBlock` at the system-info architecture's offset out of whatever TEB the thread list named, and `get_teb_address()` / `get_thread_context(..).teb` handed that TEB on as listed. A writer lists its own world's TEB: on your owner's dump of a WOW64 game (`L2.bin_2268_state.dmp`: x86 system-info stream, `CONTEXT_X86` per thread, every thread's **TEB64** listed) `+0x30` is the TEB64's `NtTib.Self`, so the "PEB" was the TEB itself and an x86 guest's `FS` was the TEB64; nothing failed (K1's pilot found it) | **additive, 2026-10-02, task PEB-TEB64** — `rdex::facts` version 18, +7 items, no signature changed. **The rule** (`rdex/src/teb_worlds.rs`): a TEB says what it is — `NtTib.Self` holds its own address at `+0x18` in a TEB32 and `+0x30` in a TEB64; a WOW64 thread's other TEB is `WOW64_TEB_DISTANCE` (`0x2000`) away, above a TEB64 and below a TEB32, and is proven by its own self-pointer too; a world's PEB is read only out of a TEB proven to be of that world's width. **The new door:** `loader.process_environment_blocks() -> ProcessEnvironmentBlocks { pub bits32: Result<ProvenPeb, TebRefusal>, pub bits64: Result<ProvenPeb, TebRefusal> }` (`of_width(TebWidth)`, `peb32()`, `peb64()` as `Option<u64>`), each world from the first thread, in the thread list's order, whose TEB proves it. `ProvenPeb { pub address, pub teb: ProvenTeb }`, `ProvenTeb { pub thread_id, pub width: TebWidth, pub address, pub proof: TebProof }`, `TebProof::{Listed, Wow64Sibling { listed }}`, `TebWidth::{Bits32, Bits64}` (`layout()`, `other()`, `of(ProcessArchitecture)`, `bits()`). `TebRefusal` (`std::error::Error`; `code()`, one registry code per variant, `PE0170`..`PE0179` in `rdex::diagnostics::REGISTRY`, which its `Display` leads with): `NoThreads` (no thread list, or no thread), `UnsupportedArchitecture` (ARM64), `NotCaptured { thread_id, teb }` (the self-pointer words are not in the dump: no width check, no PEB), `NotATeb { .. }` (captured, neither width names it), `Ambiguous { .. }` (both do), `SiblingNotProven { thread_id, listed, listed_width, sibling }` (the listed TEB is the other world's and this world's is not captured or not a TEB; `sibling` is `None` only past either end of the address space), `PebNotCaptured { teb, at }`, `PebZero { teb }`, `NoSuchWorld { width, thread_id, listed }` (claimed only on evidence: no thread proves that width, and that thread's listed TEB is proven of the other width with its sibling's place captured and holding no TEB, or an address no TEB of that width can have — a TEB32 above 4 GiB), `ListedWidthsDisagree { bits32, bits64 }` (the list holds proven TEBs of both widths, so an uncaptured one's width is not decided). **`wow64_view()` label change (fix round 1):** a dump whose TEBs show WOW64 — some thread's listed TEB and its sibling of the other width both prove — is WOW64 even when its module list names no WOW64 support module, so an x86 dump in `child_overlay.dmp`'s shape is now `Emulated32` (it was `Native`), and an x86-64 one would be `NativeOfWow64` (refused by `load`). The heap walk (`dump_heap`) decides a TEB's width by this same rule. **The old doors keep their signatures and answer the presented world** (x86 dump: the 32-bit world; x86-64 dump, including `load_native_view_of_wow64`: the 64-bit world): `peb_address()` is `process_environment_blocks().of_width(presented)`; `get_teb_address()` and the `teb` of `get_thread_context` / `main_thread_context` are the presented world's TEB of that thread, and **the new doors `thread_teb(tid)` / `main_thread_teb() -> Result<ProvenTeb, TebRefusal>` give it with its proof**: the listed one when its own self-pointer proves it (`TebProof::Listed`), its WOW64 sibling when the listed one is the other world's and the sibling proves (`Wow64Sibling { listed }`); for a listed TEB whose page is **not captured**, the width of the dump's listed TEBs is decided once from every thread whose listed TEB proves, and the listed address is accepted only when that width is the presented one (`ListedWidthProvenByOtherThreads { by }`, the weakest tier: where the TEB was, not what it holds), its sibling when that width is the other world's and the sibling proves; when **no** thread's listed TEB proves anything either way (a `MiniDumpNormal` dump carries no TEB page), the listed address **by convention**, at the lowest tier `TebProof::Unverified`: a standard writer lists the TEBs of the world its system-info stream names (a 64-bit writer: AMD64 and TEB64s; a 32-bit writer: x86 and TEB32s, measured on this host), and the presented world is the system-info stream's, so the listed TEB is taken as the presented world's; a list that disagrees with the system-info stream has been seen only from non-standard writers (your L2Reborn dump, Vex0r), and such a dump with no TEB page captured is the residual risk this tier names — **never used silently**: every use records the note `PE0180` (`teb-unverified`, severity Note; `ProvenTeb::unverified_note()`), in `FunctionExecutor::teb_notes()` (the TEB `VMContext` hung FS/GS off) and `WindowsEnvironment::teb_notes()` (the TEB last-error, TLS, FLS and the SEH stack bounds read); `get_teb_address` and `get_thread_context` have no diagnostics sink, so **a caller of either must check `main_thread_teb()` / `thread_teb(tid)` / `ProcessTrait::teb_proof()` and record the note itself**; everything else is an error that downcasts to `TebRefusal` — so these doors never answer a TEB the dump proves is of the other world. `ProcessTrait::teb_proof() -> Result<Option<ProvenTeb>>` (default `Ok(None)`; a dump answers `main_thread_teb`) is what `VMContext` hangs FS/GS off and what `WindowsEnvironment::teb_proof()` keeps. The call-stack doors (`call_stack_of`, `thread_stacks_all`, `crash_call_stack`) read the registers without the TEB, so a thread whose TEB is refused keeps its call stack. **Measured** (`rdex/tests/peb_teb_host_oracle.rs`, `RDEX_REQUIRE_WOW64_ORACLE`): a C witness's own `ProcessBasicInformation` / `ThreadBasicInformation` and, from its 64-bit build outside it, the 64-bit PEB, `ProcessWow64Information` and the 64-bit TEB, against six dumps `MiniDumpWriteDump` wrote — native x64 (64-bit world proven, 32-bit `NoSuchWorld`), WOW64 by a 64-bit writer, WOW64 by a 32-bit writer, that 64-bit writer's dump with its system-info stream patched to x86 (your dump's shape) — both worlds proven and equal to the OS in all three — and both widths with `MiniDumpNormal` (TEBs not captured: refused, never another pointer); the native 32-bit shape and your dump's shape with `CONTEXT_X86` are assembled dumps. On your two dumps (counts only): `child_overlay.dmp` lists TEB32s and yields both worlds' PEBs; `L2.bin_2268_state.dmp` lists TEB64s and yields both, `peb_address()` now the 32-bit PEB | the PEB of each world of a WOW64 dump, proven; an x86 guest's `FS` and `peb_address` are the 32-bit world's whatever TEB the writer listed | (1) Nothing to change for `peb_address` / `get_teb_address`: same signatures, now right on an x86 dump listing TEB64s; an error from either now downcasts to `TebRefusal`; on a dump that carries no TEB page (`MiniDumpNormal`) both still answer, at the `Unverified` tier — check `main_thread_teb()` / `thread_teb(tid)` and show `PE0180` beside anything that used that TEB (`FunctionExecutor::teb_notes()`, `WindowsEnvironment::teb_notes()` collect it for an executor run). (2) Ask `process_environment_blocks()` when you need the other world (the 64-bit PEB of a 32-bit view, or the 32-bit PEB of `load_native_view_of_wow64`); show a refused world by its sentence. (3) Do not compute a WOW64 TEB from the other one yourself; `ProvenTeb.proof` says how each was found |
| — (no reader answered "which C++ objects are live in this dump". A vptr scan alone could not tell a live object from a stale vptr in a freed block, an embedded member from a byte-for-byte copy of one, an array element from the array, nor say which thread is inside a constructor or a destructor of an object; the P0 census read three back-to-back vftables as one run and counted a stale vptr as live) | **additive, 2026-10-03, task K2 of the program-model kit** (`docs/superpowers/plans/2026-10-02-k2-objects-method.md`; facts version 19, baseline unmoved) — `objects::census_of_dump(loader, &heaps, &CensusOptions)` is the door: a word equal to a known vftable head is a *candidate*, and an object only when independent proofs agree. Each [`ReportedObject`] carries its state, its tier, where it was found, the class it names (`exact` or `at_least`) and the proofs behind it, all typed since stage GREEN part 2 (`ObjectState`, `ObjectTier`, `ObjectLocation`, `ClassExactness`, `ObjectProof`; `CensusStatus` on the `Census`), with `write_facts` their string projection. `objects::census` is the same rule over inputs you gathered. Measured on the DUMP-CORPUS witnesses: every truth object found at every location, every state and class right at `proven` and `observed`. What it cannot read it refuses by name, `PE0190`..`PE0197`: a module whose types it could not recover whole, a thread's world it dropped or read unbounded, a module whose code the dump does not hold, a ceiling, the objects its two copy-versus-instance rules withheld, and (`PE0197`, since fix round G3) the lifecycles it left undecided, one per thread world. No program-owned object table is read. **Changed in fix round G3 (2026-10-05; same signatures, no facts item, facts version still 19):** `in_construction` and `in_destruction` are **never above `ObjectTier::Candidate`** — what a thread is doing to an object is a hypothesis of a code analysis whose domain (every shape a compiler emits) three review rounds kept finding open; the proofs behind it (`object.lifecycle.ctor`/`.dtor`) stay listed. `object.lifecycle.unknown` keeps its meaning and now comes with a `PE0197` (`census-lifecycle-undecided`, subject `thread <id> <N>-bit lifecycle`) saying why and listing the objects: a parked call its flow does not reach (a `switch` case), a state it did not follow, a register it cannot prove is `this`, a class no deleting destructor was found for in any vftable slot, a frame in code it did not read. `Prepared` gains `seeded_classes` (the classes the destructor walk had a seed for; a store through `this` of a head no such class covers is unknown, not a constructor's), `ThreadRoots::registers` is read for its callee-saved entries only, `VptrStore::destructor` is no longer filled by `prepare` (nothing read it), and `census` sorts a copy of a `Prepared` handed in out of order instead of searching it wrong. An object inside a busy block but not at its user start no longer carries `object.heap`, an array needs a count of at least 2, and a pool without a free list walked is a candidate: members, one-element "arrays" and pools move from `observed` to `candidate` **Changed in fix round G4 (2026-10-05; FACTS 19 is unpublished, so one field removal rides it, declared here):** `VptrStore::destructor` is **removed** and `VptrStore::new(at, head)` lost its third argument (G3 left the field always `false`; VectRE does not build a `Prepared`). Additive: `ThreadRoots::ip` and `with_ip(ip)` (the thread's instruction pointer is a frame: a function storing one of an object's heads is not judged mid-function), `CensusInput::threads_incomplete` and `with_threads_incomplete()` (a world not read leaves every object whose heads code stores unknown), `Census::undecided` (every object left `object.lifecycle.unknown`, by thread world, whole — the `PE0197` messages list 64), `Census::type_descriptors` (the COL-named `TypeDescriptor`s) and `Census::seed_steps`, `Prepared::vector_deleting_classes` and `Prepared::seed_steps`. Behaviour: a callee-saved register never decides a lifecycle (unknown instead: the census does not unwind); an array element is above `candidate` only for a class with the vector deleting destructor; a thread ID listed twice is read unbounded rather than dropped. `write_facts` adds `cundecided` and `ctd` lines. **Changed in fix round G5 (2026-10-05; FACTS 19 is unpublished, so the breaks ride it, declared here; the semver baseline `22516bd` predates the census, so no `breaking:` line):** identity and lifecycle are **two answers** (ruling R2). `ObjectState` loses `InConstruction` and `InDestruction` (it is identity only: live in its block, stale, embedded, array element, …) and `ObjectProof` loses `LifecycleCtor`, `LifecycleDtor` and `LifecycleUnknown`; the lifecycle is `ReportedObject::lifecycle: Option<Lifecycle>` (`None` for a stale object) — `Lifecycle { state: LifecycleState::{Live, InConstruction, InDestruction, Unknown}, basis: LifecycleBasis::{Complete, Incomplete(Vec<LifecycleReason>)} }`. **`Live` is said only on a `Complete` basis**, from a completeness certificate per thread world whose every condition was positively established (ruling R1, a whitelist): the thread list present and not empty, every thread a thread-info list names in it, no ID twice, every thread's context read at the world's width, the stack pointer inside `[StackLimit, StackBase)`, the TEB's `StackBase` equal to every source independent of it the dump gives and given by at least one (the end of the stack's reservation in the memory-info list, the end of the thread list's stack descriptor; fix round G5b, 2026-10-06 — a disagreement is `stack_base_disagrees_*`, none `stack_base_unproven`, and the stack is read to the highest base any source gives), every word from it to `StackBase` read, its instruction pointer in code the census read; and per object no uncertain boundary below a holder, no running function storing one of the class's heads, no parked frame deciding. What is not established is `Unknown` with its reasons — never `Live` on an incomplete basis. `InConstruction`/`InDestruction` stay hypotheses (candidate grade, ruling L1) and carry the world's basis too. An incomplete lifecycle **no longer lowers the identity tier**; the one coupling kept is the class: `at_least` while the lifecycle is not `Live` **and** the object holds a vftable that some known class's chain has as a base's, or whose class's chain is not known (a part-built object of that class holds it); a leaf class's vptr names its class whatever a thread is doing. `CensusInput::threads_incomplete`/`with_threads_incomplete()` are **replaced** by `CensusInput::world_reasons`/`with_world_reasons(&[(Option<u8>, LifecycleReason)])`. A `PE0197` with subject `<N>-bit lifecycle certificate` names an incomplete certificate's reasons with counts. A module with no vftable of its own whose IAT holds a known head (a dllimport class) counts as unread code. The `cobject` line's tenth column is `-`, `<state>:complete` or `<state>:incomplete=<reason>+…`. **Changed in fix round G5b (2026-10-06; additive within FACTS 19):** the leaf-class rule needs a closed world — `objects::TypesReason`, `Census::types_open` and `CensusInput::types_open`/`with_types_open` (a module cut, refused, read in part or importing a head, or unread code, keeps every class `at_least` while its lifecycle is open); `Census::stack_bases` counts how each thread world's `StackBase` was established; three new `LifecycleReason`s (`StackBaseUnproven`, `StackBaseDisagreesReservation`, `StackBaseDisagreesDescriptor`); facts lines `ctypes` and `cstackbase`. A census of a WOW64 dump written by a 64-bit writer without a memory-info list certifies no 32-bit object: nothing independent names that world's `StackBase`. **Changed 2026-10-09 (additive within FACTS 19):** `Prepared::uncertain_code` — code a frame or an instruction pointer cannot be placed in, without opening the types. From `census_of_dump` it holds the part of an analysed module's range past what the module set proves of its extent (`PE0227`): a return address there leaves unknown what it may hide and an instruction pointer there fails the certificate, as `unread_code` does. An unproven extent alone no longer makes every certificate incomplete (`module_set_incomplete`); a source not consulted, an undecided header or region (`PE0226`, `PE0230`) and the module-list fallback still do |
| `MinidumpLoader` answered a thread's register file at the **presented** world's width only (`get_thread_context`, `main_thread_context`). The 32-bit state of a WOW64 thread in a 64-bit writer's dump was not reachable through rdex at all: the recorded context is the 64-bit frame inside `wow64cpu.dll`, and the guest's EIP, ESP and 32-bit register file live in the thread's WOW64 CPU area, which nothing read | **additive, 2026-10-03, task WOW64-CTX** (facts version 19, the same unpublished version as K2) — `MinidumpLoader::thread_context_of_width(thread_id, TebWidth)` answers a `ContextOfWidth` (the `ThreadContext` and its `ContextSource`: the dump's own record, the CPU area named by a proven TEB64's `TlsSlots[1]`, or a compatibility-mode frame's low halves) or a `Wow64ContextRefusal` whose `code()` is one of `PE0200`..`PE0212`. Both TEBs must prove by their own self-pointers and every byte read must be captured. Note the **moment**: the presented width is the dump's own record, which is the *exception stream's* copy for the thread it names (fault time), while the 32-bit world of a WOW64 thread is the thread list's (write time) — see §1.1. `get_thread_context` is unchanged |
| `list_modules` is the dump's `ModuleListStream` and nothing else, and every reader that built its module set from it — the object census among them — never saw an image only `PEB.Ldr`, a `MEM_IMAGE` allocation or a page-aligned header shows (a manual map), and no refusal said so; `hidden_modules` stood its header sweep down on the 92 of 106 corpus dumps with no memory-info list | **additive, 2026-10-06, task MODSRC** (facts version 19, the same unpublished version as K2 and WOW64-CTX; +12 items, `HeaderVerdict` on each `SetModule`) — `MinidumpLoader::module_set()` / `module_set_with(&ReadOptions)` answer a `ModuleSet`: every image any source the dump carries shows, each a `SetModule` with its `ModuleProvenance`, `ModuleExtent` (proven only by two witnesses), `ModuleName` and its `ModuleNameSource`, other names, and `ModuleCapture` (how much the dump holds); diagnostics `PE0220`..`PE0235`; limits `MAX_MODULE_SET_NAME` and `MAX_MODULE_SET_NAMES_PER_BASE` (§1.1's `module_set` row). `list_modules` is unchanged. **`hidden_modules` shares the set's judgement of a header** and keeps its three signatures: the strict door now also refuses on `PE0226`, `PE0230`, `PE0231` and `PE0234`; the lenient doors return `PE0225`, `PE0226`, `PE0230`, `PE0232` and `PE0234` among their diagnostics. **A PE header inside a module's proven extent (two witnesses) and not on a 64 KiB allocation granule is part of that image and is not reported by `hidden_modules`**; one on a granule, or inside a claim only one witness confirms, is judged on its own (and inside an unproven claim, undecided: `PE0230`). **`census_of_dump` takes its modules from the set** (2026-10-06): the stream's modules first in the stream's order, then every other member by base, under the same `MAX_CENSUS_MODULES` / `MAX_CENSUS_IMAGE_BYTES` cut; every analysed member is a frame boundary; the set's diagnostics are among `Census::refusals` at their own codes and severities; a refused set (a ceiling) falls back to the stream with a `PE0194`, subject `module set`, and `TypesReason::ModulesCut` |
| — (the debug-directory readers were reachable only at `rdex::pe_debug` and the crate root, not through the facade) | **additive, 2026-10-09, task FACTS20 (your R30)** (facts version 20, baseline `22516bd` unmoved). **R30.1:** `read_pe_debug_directory`, `read_pe_debug_directory_from_memory`, `DebugEntry`, `DebugPayload` and `PdbInfo` are in `rdex::facts` (§6's debug-directory row); their signatures are unchanged. **R30-CODES:** the two readers refuse with `pe_debug::PeDebugError` (their `anyhow` errors downcast to it, the sentences unchanged in substance; a read the memory refuses now says `reading <range> of <image>: <n> bytes at RVA <rva>: the memory does not hold them at <address>: <why>`), and `read_pe_debug_directory_typed` / `read_pe_debug_directory_from_memory_typed` answer it typed. One code per variant: `PE0236` `Headers` (a module's headers or its debug slot unreadable), `PE0237` `NotWholeEntries`, `PE0238` `TooManyEntries` (above `MAX_DEBUG_ENTRIES`), `PE0239` `OverflowsRva`, `PE0240` `OutsideImage` (past `SizeOfImage`), `PE0241` `PayloadAboveCeiling` (above `MAX_DEBUG_PAYLOAD_SIZE`), `PE0242` `RvaAboveBase` (`base + rva` overflows), `PE0243` `Unreadable` (pages the dump did not capture); `DebugRange` says whether the directory, an entry or a payload was refused. **The census answers an address:** `Census::object_at(addr) -> Option<&ReportedObject>`, `O(log n)` by a binary search over disjoint segments built once with the census. `Census::objects` is ascending by `(start, width)`. Each `ReportedObject` gains `end` (one past the last byte the census attributes to it) and `extent: ObjectExtent` — `Block` for the object at a busy or free heap block's user start whose size the walk measured (the block's user end, an upper bound), `Vptrs` for every other (one past its last vptr word, a lower bound: the census does not recover class sizes). **Overlaps:** of the objects whose `[start, end)` holds `addr`, the answer is the innermost, the greatest `start`; at one start, the first in `objects` order (the narrower width). A member's vptr names the member; the owner's block past the member's extent names the owner. `write_facts` is unchanged. **`Census: Send + Sync`**, pinned at compile time (with `ReportedObject` and `ObjectExtent`) by `rdex/tests/census_send_sync_test.rs`, which also shares one census across a thread: it can sit in a salsa result as it is. **What a census costs (measured 2026-10-09, `cargo run -p rdex --release --example census_cost -- <dump> --rounds N`, one dump per process, on a host other builds were loading to 100% CPU, so wall times are upper figures; dated, not compared):** a large 64-bit process dump (1523 MiB, 1523 MiB captured; 448,761 candidate words, 19,771 objects), `--rounds 3`: census median 79.4 s (min 56.9 s, max 80.2 s), heap walk median 60 ms; peak working set 1975 MiB (it counts the dump's mapped pages the census touched: 1536 MiB before the timed rounds), peak private bytes 540 MiB. The 106 dumps of the corpus `cargo xtask corpus-check` reads (`<corpus>/manifest.tsv`), `--rounds 1` each: every one loaded and censused, census median 1.47 s, max 17.2 s (a 372 MiB capture), 287 s in all; largest peak working set 865 MiB, largest peak private bytes 539 MiB. The figures include building the `object_at` index |
| `diagnostics::REGISTRY`'s lines for `PE0046` (`rtti-scan-summary`) and `PE0042` (`rtti-ceiling`) said `[Note]` and `[Degraded]`, while type recovery wrote `PE0046` **`Degraded`** at four places (a page the memory does not hold, an image fact not read, the import directory refused, the code scan's ceiling) and `PE0042` **`Note`** at one (the count of classes whose base chain reached `MAX_HIERARCHY_PATH_DEPTH`) | **same signature, different answer, 2026-10-16, task R38.1 (your R38.1):** both lines are `[Degraded, Note]` (`Refusal::registry_entry` answers that), and the doc table says `Degraded / Note`. No pair rdex writes is outside its line any more, and that is checked rather than remembered: the xtask guard `every_written_code_and_severity_is_in_the_registry` reads every place rdex names a code with a severity and fails on a pair the registry does not list; a place whose severity or code is a variable must be argued in its tables with its count, and an unargued one fails (the could-not-measure bucket is capped at zero). It found exactly these two. `Refusal::new` stays unchecked, so your own codes in your own `Refusal`s are unaffected | drop `NOT_ONLY_NOTES`: read the level from `registry_entry()`; `PE0042`'s level for you does not change (it was not all-`Note` before either) |
| an import descriptor (not the all-zero terminator) with `Name == 0` refused **the whole** import or delay-load directory (`PeImportsError::NoLibraryName`, task ARCH-AUDIT-3c), and one with `FirstThunk == 0` the whole import directory (`NullFirstThunk`); a delay-load descriptor with `ImportAddressTableRVA == 0` the whole delay-load directory (`DelayDescriptorIncomplete`), and a nameless one without `RVA_BASED` the whole delay-load directory (`DelayNotRvaBased`) | **same signature, different answer, 2026-10-16, task R38.2 (your R38.2) and its fix round 1, decided by the host** (`rdex/tests/import_terminator_host_oracle.rs`, `RDEX_REQUIRE_IMPORT_TERMINATOR_ORACLE`; ntdll 10.0.26200, `TimeDateStamp 0x5ffc11eb`; **PE32+ and PE32 images**, PE32 in a WoW64 child, 64 cases, the two widths answering alike in every one): the **Windows loader ends the import chain** at a descriptor with `Name == 0`, `FirstThunk == 0` or both, first or in the middle — it binds the descriptors before it and neither binds nor loads the library of any after it — so `read_pe_imports*` (both doors) list the descriptors before it and stop, and say so: `ImportNote::ChainEnded`, `Degraded` **`PE0121`** (`import-chain-ended`). For **delay-load** descriptors the OS resolves each slot through its own descriptor when called (`ResolveDelayLoadedAPI`: the descriptors after one with no name or no IAT resolve), while a walk by library name (`ResolveDelayLoadsFromDll`, MSVC's `__HrLoadAllImportsForDll`) stops at one with no name; so `read_pe_delay_imports*` leave such a descriptor out and **read on past it** (as the per-descriptor resolution does, although the walk by name stops there: bytes after a nameless descriptor are read as descriptors, bounded by `MAX_IMPORT_DESCRIPTORS` and the walk's refusals), saying so: `ImportNote::DelayDescriptorSkipped`, `Degraded` **`PE0122`** (`delay-descriptor-skipped`), on the `_with_diagnostics` doors — the memory door has one now, `read_pe_delay_imports_from_memory_with_diagnostics` (facade version 22). That holds **whatever the descriptor's `Attributes`** (fix round 1, review M7: a nameless one without `RVA_BASED` was measured the same, and no longer refuses with `DelayNotRvaBased`, and one with a name and no IAT without `RVA_BASED` was measured the same as one with the bit; one that names a library, has an IAT and lacks `RVA_BASED` still does). `NoLibraryName` and `NullFirstThunk` are no longer produced (kept for your matches; they go at the next declared break); a delay-load descriptor with no name table is still `DelayDescriptorIncomplete` (not measured against the host). **Where the entries reach you:** the function map, the data map and type recovery say them when they read the tables themselves. A table handed in to `ParsedImage` carries them only with its notes or diagnostics: `with_imports(imports, notes)` carries `PE0121` (the notes), and since fix round 1 (review I1) `ParsedImage::with_delay_imports_and_diagnostics(imports, diagnostics)` carries `PE0122` and `PE0016`; **`with_delay_imports(imports)`, the door `vect-image/src/pe.rs:1013` calls, carries none** — hand in the pair `read_pe_delay_imports_with_diagnostics` returned. **The delay rebuild:** `rebuild_delay_imports_from_memory*` now returns **`Ok`** with the skipped descriptor absent where it refused with `PeImportsRebuildError::DelayDirectory(NoLibraryName)`, and `RebuiltImports` says nothing of it: the walk door's `PE0122` (`read_pe_delay_imports_from_memory_with_diagnostics`, which R38.3 already says to call first) is where it is said. **Also, same signatures** (review M5): the data map now carries an image's import notes as `PE0120`/`PE0121` (it dropped them before) and the delay walk's `PE0016` and `PE0122`; the function map carries the delay walk's `PE0016` (dropped before) and `PE0122`; `FunctionExecutor::bind_pe_imports` / `bind_pe_delay_imports` bind the list the loader binds — the descriptors before a chain's end, the delay descriptors that resolve — where they refused the whole image, and say nothing of what they left out; the loader-written ranges (task ARCH-AUDIT-2a0) are the slots of that same list | the loader's chain is what the image runs with; a refusal of the whole directory listed nothing the loader binds | where you treated `NoLibraryName` as "the directory is unusable", read the list and look for `PE0121`/`PE0122` (or the two `ImportNote` variants; the enum is `#[non_exhaustive]`): the list is the loader's. At `vect-image/src/pe.rs:1013`, hand in `with_delay_imports_and_diagnostics(&delay[..], diagnostics.clone())` from the `(delay, diagnostics)` you already hold, or the map will not name a skipped delay descriptor |
| `rdex::rtti`'s field-carrying variants — `TypeKind::Pointer`, `BaseOffset::{Fixed, ThroughVbtable, ThroughVtable}`, `VTableEnd::{NextHeader, NotCode, Foreign, Ceiling, ImageBudget, NotAddressTaken, Referenced, NotRead}`, `VTableKind::Construction`, `PathSearchCap::{Depth, Paths, Steps}` — constructible and matchable without `..` outside rdex (the enums were `#[non_exhaustive]`, their variants not); and `rdex::data_map::RttiObject`, an enum of the same nine kinds as `rdex::rtti::RttiKind`, which `ItemKind::Rtti` carried, mapped from `RttiKind` by hand | **breaking, 2026-10-16, task R38 fix round 1 (reviews I3 and M1)** (`rdex/semver-baseline.rev` moved to the commit's parent `fe9759a` with a `breaking:` line, and again to `e8ca72b`, the parent of the `PeRttiError` commit, with its own; `rdex::facts` version 22, still unpublished, now a `breaking:` block: `- data_map::RttiObject`, `+ rtti::RttiObject`, `~ data_map::ItemKind`) — each of those variants is `#[non_exhaustive]` itself: built only inside rdex, matched with `..` (a tuple one as `BaseOffset::Fixed { 0: offset, .. }`); `data_map::RttiObject` is gone, `ItemKind::Rtti(RttiKind)` carries type recovery's own kind, and `rdex::facts::RttiObject` is type recovery's struct (`va`, `len`, `kind`, `symbol`, `class`). `VTableHeader::{Msvc, Itanium, Rust}` are not marked: each one's one payload is a `#[non_exhaustive]` struct, which can grow without a break. By the controller's ruling, in the same break, every field-carrying variant of `rdex::rtti::PeRttiError` is marked too (in the facade since version 10): `Headers`, `UnsupportedMachine`, `SectionUnreadable`, `TooManyClasses`, `TooManyVTables` (`~ rtti::PeRttiError`). And R38.2's two `ImportNote` variants, `ChainEnded` and `DelayDescriptorSkipped`, are `#[non_exhaustive]` at variant level, and `DelayDescriptorSkipped` gains `attributes: u32`: a VA-based descriptor's name field is said to be a VA, and is not read as an RVA (review of fix round 1, N8; `~ pe_imports::ImportNote`; the baseline moved a third time, to `428cf9c`, with its own `breaking:` line) | the enum-level attribute lets a variant be added, not a field to a variant; and one vocabulary is not two: the data map's RTTI kind and type recovery's `RttiObject::kind` at the same address are now the same value (`facts_reexports_test::the_data_maps_rtti_items_and_type_recoverys_rtti_objects_share_one_kind`) | **one site: `vect-image/src/pe/types.rs:58`, `Err(PeRttiError::UnsupportedMachine { machine })` becomes `Err(PeRttiError::UnsupportedMachine { machine, .. })`**; nothing else (grep of VectRE `crates/` at `35671dd1`, 2026-10-16: `ImportNote` is matched only as `NoNameTable { slots: n, .. }` at `vect-image/src/imports.rs:124`, unchanged; `PeRttiError` is matched only there, by `Cancelled` and `UnsupportedMachine`; no `RttiObject`, `ItemKind::Rtti`, `RttiKind`, `BaseOffset`, `VTableKind`, `PathSearchCap` or `TypeKind`; `VTableEnd` only in comments); none of these was reachable through the facade before version 22. A pattern spells `VTableEnd::NotCode { at, value, .. }`, `ItemKind::Rtti(kind)` with `kind: rdex::facts::RttiKind` |
| `PeImage::load_at` / `load_with(.. .base(b))` wrote the load base into the mapped header's `OptionalHeader.ImageBase` of **every** image mapped away from its preferred base; so did every door built on it: `ProcessSnapshot`'s `FileInferred` header bytes of a dump module (a `MiniDumpNormal` dump captures no header page), `MinidumpLoader::module_image_from_disk*`, `memory_with_disk_images`, `PeProcess` at a chosen base. `PeImage::from_mapped_memory(memory, base)` and `from_mapped_memory_moved(memory, base, relocated_for)` served `base` there for every image, in place or moved | **behaviour only, 2026-10-19, task IMAGEBASE-FIXED-COLLISION and its fix round 1** — the same signatures, no facts version, no baseline move. One rule for every door: the served header's `ImageBase` is what the loader leaves at that base. **The load base when `DllCharacteristics` has `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (0x40); otherwise the file's value** — for `from_mapped_memory*`, the value the pages hold, which for a fixed-base module is the file's. Only bit 0x40 decides (`0x8100` keeps, `0x8160` rewrites). Relocation sites are applied as before, and the two refusals of the rewrite (a header too short for the field, a PE32 image above 4 GiB) stand for every moved image | measured on this host 2026-10-19 (`rdex/tests/pe_image_host_oracle.rs`, module `image_base`, real loads with `DONT_RESOLVE_DLL_REFERENCES`, the whole header compared with `load_at`), **at PE32+ in the test process and at PE32 in a WoW64 child**, each with the bare bit and with realistic flag sets: a `DYNAMIC_BASE` DLL's mapped header says its load base; a fixed-base DLL relocated by `ntdll` over a taken base keeps its preferred base; and so does a fixed-base DLL that Mandatory ASLR (`FORCE_RELOCATE_IMAGES_ALWAYS_ON`, a child created with it, at both widths) moved off a **free** preferred base. So the header alone decides. One of your vex0r 0.1.0 captures agrees in the direction it can show (2a2 design E12, folder 17_05_49: 9 non-`DYNAMIC_BASE` modules of the WoW64 `l2.bin` whose header `ImageBase` differs from the load base, every `DYNAMIC_BASE` one equal). Before this, the snapshot served such a module's header with a value the process never held, which is 2a1's falsifier | nothing to call differently. What changes is the answer: for a fixed-base module mapped away from its preferred base (`DllCharacteristics & 0x40 == 0`), the header `ImageBase` read through any of these doors is now the **file's** value, as the process held it. If you computed a module's load base from its header, use the module list's base, which was always the authority. Your manifest check `0014` ("manifest base ≠ header → manifest wins, with a line") fires on exactly these modules, and they are not a finding |
| the cold cost of your PE open and function map: `pointer_tables_from_parsed_with` and `FunctionMap::of_parsed_with` decoded every function with per-instruction overhead — a decoder built and the image's stored runs looked up per instruction, a SipHash set insert per instruction, iced's `InstructionInfoFactory` over every instruction of every function whether or not it dispatches, a SipHash lookup of every 4-byte word of every section in the MSVC RTTI scan, two allocations per `UNWIND_INFO` read | **performance only, 2026-10-20, task R39 Phase A** — the same signatures, the same answers (every output of your open's and map's calls pinned on 31 shipped images including SysWOW64 PE32s and on the blind fixtures, `rdex/tests/reopen_identity.rs`; every cancellable door asks its probe exactly as often as before, `cancel_asks.expected`), no facts version for this row. A range is borrowed once and decoded by one decoder, the walk's visited set is kept and hashed by a 64-bit finaliser, the register index of a jump-table unit is built only when the dispatch analysis asks, the RTTI word scans test the keys' span before hashing, `read_unwind_info` reads its codes on the stack | measured on this host 2026-10-20 (`rdex/examples/reopen_cost.rs`, release, `--no-default-features` as you build, least of 15 rounds interleaved under the host lock): mshtml `pointer_tables` 783 → 440 ms, the map 585 → 279 ms, your calls' total 1406 → 755 ms; shell32 474 → 243 ms; combase 213 → 112 ms. A `parallel` fan-out of both decodes was built, answered identically, and measured at no gain (rayon's wake-ups cost what the decode saved), so it was withdrawn | nothing to call differently. `parallel` gives you nothing measurable here either; keep it off |
| the gate's tree digest (`cargo xtask gate`'s pass line, `tree <digest>`) hashed every digested file's raw bytes, so one commit checked out with CRLF on disk (a `core.autocrlf` checkout) and with LF digested apart; and the facts marker moved over a green gate whose digested inputs included files git does not track | **gate only, 2026-10-21, task xtask A (TREE-DIGEST-WORKTREE)** — not rdex's API and no baseline move. Text inputs are hashed with CRLF read as LF (`bin` and `root` inputs raw), and each path and content is length-prefixed, so two checkouts of one commit digest alike. **Every tree digest changed once with this task**: a digest quoted before it is not comparable with one after (c9c2d49f: `935072b3d66572a1` before, `bcd8bb734db1a982` after). A digested input git does not track is named in the pass line (`, K untracked input(s): …`) and stops the facts marker (`facts marker not moved: untracked inputs under the digested roots (…)`, or `… untracked inputs not checked` when git could not say) | re-take any tree digest you keep for comparison from a gate run after this task; a marker that did not move names its reason in the pass line, §6 |
| your `vect-image` `directories::has_handler` read one `UNWIND_INFO` byte and counted a bare `/GS` cookie check as a handler; `vect-ui` `chunk_build.rs` kept its own `UWOP_*` decoder; `pe::module_section_spans` parsed the 40-byte section headers itself; `rebuild_imports_from_memory*` and `MinidumpLoader::thread_stacks_all` could not be cancelled (your R19′, R20, the R8 repeat) | **additive, 2026-10-20, task FACADE4** (facts version 27, baseline `428cf9c` unmoved, published). **R19′:** `frame_facts(memory: &dyn MemoryTrait, base: u64, function: &PeRuntimeFunction) -> Result<FrameFacts, FrameFactsError>` and `frame_facts_resolving(memory, base, function, handler_names: &dyn Fn(u64) -> Option<String>) -> Result<FrameFacts, FrameFactsError>` (`rdex/src/frame_facts.rs`). `FrameFacts` (`#[non_exhaustive]`, every field public): `function`, `resolved` (after `RUNTIME_FUNCTION_INDIRECT`), `chain: Vec<ChainLink { entry, info: UnwindInfo }>` (the entry's own first, the primary last), `version`, `size_of_prolog` (the entry's own), `saved_integers` and `saved_xmm: Vec<SavedRegister { register, slot: i64, how: SaveHow::{Push, Move { displacement }}, code_offset, link }>` in execution order over the folded chain (the primary's codes first; `integer_slot(reg)` / `xmm_slot(reg)` give the caller's value's slot, the first save), `frame: Option<FrameRegister { register, offset, value: i64, link }>`, `establisher_frame: i64`, `stack_allocation: u64` (eight per push plus every `UWOP_ALLOC_*`), `machine_frame: Option<MachineFrame>`, `epilogs: Epilogs::{NotApplicable, None, Described { size, starts }}` and `handler: Option<Handler { flags, rva, language_data_rva, kind: Option<HandlerKind> }>` (the primary's; `GsHandlerCheck` for a bare `/GS` check, apart from `__C_specific_handler`, `__CxxFrameHandler3/4` and `__GSHandlerCheck_SEH/_EH/_EH4`; by code shape in `frame_facts`, by your resolver first in `frame_facts_resolving` — an import thunk of `__C_specific_handler` is `None` by shape alone). **Every slot and the allocation are bytes from the stack pointer the function was entered with** (the return address's slot) — **except when `machine_frame` is `Some`**: then they are bytes from the stack pointer at the first instruction of an interrupt or exception entry, the CPU's machine frame above it, and the unwinder takes `Rip` and `Rsp` out of that frame. **`stack_allocation` is the fixed frame**: with a frame register the body may allocate more (`alloca`, a run-time `_chkstk`), which it does not count, so the body's `Rsp` is the entry's minus it only when `frame` is `None`. **These are the facts the unwinder honours, not what the code does**: nothing reads the prologue's instructions, and a hostile image can state saves its code never makes, so on an image that may be hostile do not rank them above evidence from the code. and the invariant is the unwinder's: at a pc in the body, past `SizeOfProlog` and in no epilogue, `virtual_unwind` and the host's `RtlVirtualUnwind` restore each named register from the named slot and leave `Rsp` at the entry's plus eight (`rdex/tests/frame_facts_host_oracle.rs`, `RDEX_REQUIRE_FRAME_FACTS_ORACLE`; the figures are in the FACADE4 report row of `docs/VECTRE-REQUESTS-STATUS.md` row 54). A fragment answers for the whole function: its primary's prologue, then its own codes; the moved saves are relative to the entry's establisher frame, as the unwinder takes them. Refusals: `FrameFactsError`, `#[non_exhaustive]`, `code()` — `NoUnwindInfo` `PE0317` (an `UnwindInfoAddress` of zero: neither unreadable nor refused), `IndirectUnresolved` `PE0318`, `Info { depth, entry, error: UnwindInfoError }` with the reader's own code (`Indirect` `PE0310`, `AddressOverflow` `PE0311`, `Unreadable` `PE0312` — a chained record whose primary the memory does not hold is this, at the primary's depth, never the fragment's facts alone — `Version` `PE0313`, `CodesPastCount` `PE0314`, `SpareCode` `PE0315`, `UnknownOp` `PE0316`), `ChainedIndirect` `PE0319`, `ChainCycle` `PE0320`, `ChainTooDeep` `PE0321` (past `MAX_CHAIN_DEPTH`, the unwinder's bound), `EpilogInVersion1` `PE0322` (op 6 in a version-1 info: the retired `UWOP_SAVE_XMM`, a no-op to the host, so what it saved is not stated), `SetFpregWithoutFrameRegister` `PE0323`, `FrameRegisterNeverSet` `PE0324`, `EpilogOutsideFunction` `PE0325`, `Inconsistent` `PE0329` (codes that, undone in the unwinder's order from the body, state another frame than they state forward — two `SET_FPREG`s around a push of the frame register; found by the `frame_facts` fuzz target, never on System32), `MachineFrameMisplaced` `PE0330` (a `UWOP_PUSH_MACHFRAME` that is not the first code the prologue runs, or a second one), `StackPointerOperand` `PE0331` (`rsp` pushed, saved or named the frame register; fix round 1). **Your alternative is there too**: `read_unwind_info` (its `anyhow` error now downcasts to `UnwindInfoError`, the sentences the same with the memory's own after a failed read), `read_unwind_info_typed`, `UnwindInfo`, `UnwindCode`, the `UNW_FLAG_*` constants, `RUNTIME_FUNCTION_INDIRECT`, `HandlerKind`, `identify_handler_by_code`, `resolve_handler_kind`, `virtual_unwind`, `ContextPointers`, `epilogue_at` and what they name (§6's frame row): `chunk_build.rs`'s decoder can go, and `has_handler`'s byte becomes `frame_facts(..)?.handler.and_then(|h| h.kind)`. **R20:** `mapped_sections(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<MappedSection>, MappedSectionsError>` (`rdex/src/pe_image.rs`) reads `NumberOfSections` headers at the optional header plus `SizeOfOptionalHeader`, one 40-byte read each, never `SizeOfImage`; each section mapped by the loader's own rule (`mapped_size` is `VirtualSize`, or `SizeOfRawData` when it is zero, rounded to `SectionAlignment`; `permission` from `Characteristics`), so it equals `PeImage::sections` of the module's file. Refusals, `#[non_exhaustive]`, `code()`: `Headers` `PE0326` (`mapped_headers` refused them), `TableOutsideHeaders` `PE0327` (the table runs past `SizeOfHeaders`), `Unreadable` `PE0328`, `Geometry { error: PeLoadError }` with the loader's code (`PE0003`, `PE0004`, `PE0013`, `PE0015`). **Where it answers otherwise than your `section_table::sections`:** your parse keeps a table with overlapping sections and sizes each by `max(VirtualSize, SizeOfRawData)`; this door refuses an overlapping table (`PE0004`) as the loader does and sizes by the loader's rule, so a hostile table that your `disjoint` smoothed over is a refusal here — keep your `None` path for it. One carve-out from "equals `PeImage::sections`": a table running past `SizeOfHeaders` is `PE0327` here, where `PeImage::load` of the file reads it from the file. **R8 repeat:** §7's `rebuild_imports_from_memory_with`, `rebuild_delay_imports_from_memory_with` and `MinidumpLoader::thread_stacks_all_with`; `PeImportsRebuildError::Cancelled`'s sentence now names the rebuild too | `const _: () = assert!(rdex::facts::FACTS_VERSION == 27);` once published; nothing you call today changes |
| — (nothing in rdex named an image's statically linked CRT helpers; your R22 asked for them by code shape, as `Vec<(rva, CrtHelper)>`, and your text said the x64 cookie check preserves everything but the flags) | **additive, 2026-10-23, task R22** (facts version 28, baseline `428cf9c` unmoved, published). `crt_helpers(parsed: &ParsedImage<'_>, map: &FunctionMap, options: &CrtHelperOptions) -> Result<CrtHelpers, Cancelled>` (`rdex/src/crt_helpers.rs`): each helper by **role** (`CrtHelperKind`), its body (`HelperBody::InImage { rva, thunks }` or `Imported { slot_rva, library, name }`), what decided the role (`Identity`: a name, an anchor shape confirmed by sandbox runs, a GS handler's code shape, or the cookie check's mismatch target) and where its effect comes from (`Effect::{Observed, ByName, Refuted}`; `Refuted` carries no usable ABI, `PE0333`). Candidates not confirmed are answered with their refusal (`CrtHelperCandidate`, `PE0332`); an `AnchorShape::ImportCall` candidate's `rva` is the **IAT slot**, and `AnchorShape::Named` is a named body a sandbox limit kept from a verdict. Ceilings `MAX_CRT_HELPER_CANDIDATES_PER_SHAPE`, `MAX_CRT_HELPER_STEPS_PER_IMAGE` (`PE0334`), the certificate budget `PE0335`. `CrtHelperOptions::with_symbols` (a symbol that **starts** at the address, the first your source lists there) and `with_symbol_list` (the fast path: only role-named code addresses are asked; `__imp_` names, import slots and addresses outside held executable bytes are refused); a resolver alone gives the same answers at a bounded higher cost. **Corrections:** x64 `__security_check_cookie` changes `rcx` (`rol(K, 16)` on every run); an x86 alloca probe writes its own scratch below the caller's stack pointer. The rules (the CRT and loader library list, including `ntoskrnl.exe` and `win32k.sys`; the aligning stub that hands off to the plain probe; the two shapes of a body a limit kept from a verdict; `tcblaunch.exe`'s `ret 0` check answered by name; noreturn from names; R21's helper rule; R22b announced) are in §1.4's "CRT helpers by role and behaviour" | `const _: () = assert!(rdex::facts::FACTS_VERSION == 28);` once published; stop assuming the x64 cookie check preserves `rcx`; nothing you call today changes |
| `FunctionMap::of_with_type_recovery_with` / `of_file_with`, `rtti::recover_types_with`, `pointer_tables_from_memory_with`, `objects::census_of_dump`, `data_map_of_dump_module` / `data_map_of_memory`: on a cold dump of a large module (`msedge.dll`), stretches of 75 to 470 ms passed without asking your cancel probe (the zero-page check of a lent section, each module's disk-image search in the census, the data map's last merge and gather) | **2026-10-23, task CANCEL-COLD-GAPS — same signatures, same answers, more asks** (no facts version, no baseline move). The probe is now asked per page in those stretches; on `mshtml.dll` a type recovery makes 4 or 5 more asks in all, a data map up to 198 more (`rdex/tests/cancel_asks.expected`). A cancel lands sooner; nothing else changes | nothing; your probe is called more often, so keep it cheap (an atomic load) |
| — (R21: the consumer assembled function summaries outside rdex) | **R21, FACTS 29, published.** `probe_function` / `probe_function_with` (feature `oracle`) restore one environment snapshot and run one function with explicit sentinels/arguments, typed endings, ordered model calls, completed guest writes, register provenance and bounded handler traces. Scratch pointers default; limits and evidence rules in §1.7. Native Windows comparisons pin nested dispatch; every bridge walk is bounded. Measured 2026-10-24, `cargo xtask probe-reach`, recorded in `rdex/tests/probe_reach.recorded`: system scratch+R22 **2866/7792=36.781314%**, plain+R22 **879/7792=11.280801%**, PE0343 **22/7792=0.282341%**. Corpus wording: **rdex FunctionMap population, not comparable**. | Observations of one modeled run; CRT contracts and unchecked continuations retain their stated tiers. Limits/cancellation give no function-wide verdict. | Import through `rdex::facts`; use a wildcard on non_exhaustive enums; construct `WinEnvState` through `WindowsEnvironment`, never a struct literal. Folder adapters **MUST forward `ProcessTrait::import_directory_appendix`**. |
| every import reader (`read_pe_imports*`, `read_pe_delay_imports*`, their `_from_memory` twins) copied every name it read, bounded only by `MAX_IAT_SLOTS` and `MAX_IMPORT_NAME_LENGTH` (2^20 × 2 × 4,096 bytes from one walk); `pe_imports_rebuild`'s per-slot export names were unbounded | **2026-10-30, tasks IMPNAME and IMPNAME2 (FACTS 30, published 2026-11-10) — same signatures, a refusal where there was an answer** (no baseline move): one walk's copied names are held to `rdex::limits::MAX_IMPORT_NAME_BYTES` (2^20 × 64 bytes), charged before each copy; past it the walk is refused with `PeImportsError::NameBytesAboveCeiling` (the rebuild with `PeImportsRebuildError::NameBytesAboveCeiling`), new variants at the end of `#[non_exhaustive]` enums, so no existing discriminant moved. The largest real walk measured is 79,134 bytes (`shell32.dll` delay-load), about 850 times under it. The constant is at `rdex::limits`, not in `rdex::facts`. A directory above it also fails `loader_written`'s walk, so x86 discovery loses the IAT and load-config ranges on such an image. | Real images are about 850 times under the ceiling; a hostile one is refused by name instead of costing gigabytes. | Match the new variants through your existing wildcard arm; nothing else. |
| the x86 SEH dispatcher (`rdex::winapi`, the FS:[0] chain walk of a guest exception) called a registered handler wherever it pointed | **2026-10-30, task X86-FINISH (FACTS 30, published 2026-11-10) — same signatures, a refusal where there was a call** (no baseline move): a handler outside every image and every executable page (unmapped, or mapped without execute permission) is not called; the dispatch returns `EmulatorError::HookError` naming the record, the handler and why (the host's `RtlIsValidHandler` refuses it too, inferred from ntdll). | A handler in no executable memory faults at its first fetch on the host; calling it gave an answer the host never gives. | None, unless you matched a guest call into such a handler; the refusal's text names it. |
| every `FunctionMap::fingerprint()` (x64, x86, managed) under DOMAIN v1, and candidates without a reason | **FACTS 30 (published 2026-11-10) — every map's fingerprint changes** (task X86-RECALL): DOMAIN v2 (`rdex::function_map::FunctionMap facts v2`) and a reason byte per candidate (`Candidate::reason`, `serde(default)`), so a map whose functions and candidates did not move still has a new fingerprint, x64 and managed images included, and with `FunctionMapOptions::without_x86_discovery` too. | The fingerprint names its encoding's version; the encoding gained the candidate reason. | Treat every persisted fingerprint or cache key from version 29 as stale and rebuild it once; compare maps across the two versions by their functions and candidates, not by fingerprint. |
| x86 discovery published a catch funclet's continuation (`mov eax,imm32; ret`) as a start, left an EH3 scope table's handlers as relocated-pointer starts, and read no `lea r32,[disp32]` as evidence | **FACTS 30 (published 2026-11-10), task X86-NOCF-D2 — same signatures, other decisions** (no baseline move): on a path an anchored C++ funclet reached, the continuation is walked as its function's code and proposes nothing; a table an FS:[0]-registering immediate names is also read as a header-less EH3 table, whose handlers are `CandidateReason::ScopeFunclet` (filters stay starts); a relocated `lea r32,[disp32]` is `Evidence::CodeImmediate` with `site` its displacement field. Not gated on a Guard CF table: on chrome.dll x86 the starts do not move and 52 candidates per padding change or gain a reason, so its fingerprint moves. | The laboratory revision `x86_recall_nocf.rs` (`nocf-abdl`) was the decision oracle for this task; since X86-TABLE-ORDER (next row) it is `x86_recall_nocfk.rs` (`nocf-k`). The false starts these rules remove are the no-CF classes the forecast found. | Re-take any stored x86 fingerprint. A `CodeImmediate` site may now name a `lea` displacement, not an immediate. |
| x86 discovery read a jump table that two dispatches share under the cap of the dispatch that read it first in a round: a register switch with a proven bound, read first, cut the table short for a `jmp [idx*4+T]` over it, and an `FF 24` jump read first let a register switch follow entries past its proven bound | **FACTS 30 (published 2026-11-10), task X86-TABLE-ORDER — same signatures** (no baseline move): each dispatch reads a shared table under its own cap (a register switch its proven bound, any other dispatch 1,024 entries), whichever dispatch read it first and in either walk order. The decisions on every corpus image did not move (x86: dev 138, C2 40, D1 100, qjs 24, SysWOW64 6, in both walk orders; x64: G4 140), and on chrome.dll x86 the starts and the fingerprint did not move. | The laboratory revision `x86_recall_nocfk.rs` (`nocf-k`: `nocf-abdl` with its table cache keyed by (table, cap)) is the decision oracle, and the library's test-build shadow since task X86-SHADOW-K. | Nothing. A map of an image where two dispatches with different caps share one table in one round can move either way: it may gain what the longer reader reaches, and lose what a register switch read after an `FF 24` jump followed past its proven bound; its fingerprint then moves. |
| `PeSymbolizer`, `objects::census_of_dump` and `data_map::data_map` / `data_map_of_dump_module` / `data_map_of_memory` (with no map handed in) built each module's map with x86 discovery on and no way to turn it off | **additive, FACTS 30 (published 2026-11-10), task X86-REVIEWFIX:** `PeSymbolizer::without_x86_discovery` / `x86_discovery`, `CensusOptions::without_x86_discovery` / `x86_discovery`, `DataMapOptions::without_x86_discovery` / `x86_discovery`; each builds its maps under `FunctionMapOptions::without_x86_discovery`. A map handed in to the data map is used as it is. Independently of these: with discovery on, a PE32 image whose Guard CF function table the reader refuses (`PE0091`) gets the map without x86 discovery and a `PE0370` note saying so, as the decision laboratory refuses such an image. | The opt-out is the escape hatch of the owner's ruling of 2026-10-27; it now reaches every door that builds a map for you. | Optional: call them where an x86 module's map must cost what it did at version 29. |
| x86 discovery followed no register-form switch (`mov r32,[idx*4+T]; jmp r32`): the table's slots stayed relocated pointers and their targets were followed only as such | **FACTS 30 (published 2026-11-10), task X86-NOCF-D2a — same signatures, other decisions** (no baseline move): a register switch whose index range check (`cmp idx,N` or `sub idx,N`, then `ja` or `jae`, possibly through a store and reload of the index on the stack) is found before the load has a proven entry count (N+1 after `ja`, N after `jae`), held to the table's own run of relocated code pointers. Discovery consumes exactly that many slots as the table's before the walks (in the same pre-read as the `FF 24` tables), and then follows their targets, at most the bound. So a callee reached only through a case can become a new start, and a relocated pointer in a consumed slot, which was a candidate (a case label), becomes `CandidateReason::Data`, as for an `FF 24` table. Without a proven count no slot is consumed and nothing is followed. The map's fingerprint moves wherever this happens. | Rule (a) of the decision revision `nocf-abdl`, the compiler switch on images without a Guard CF table; the library equals the revision (since task X86-SHADOW-K, `nocf-k`) on every image of the equality sets. | Re-take any stored x86 fingerprint. A map of an image with such switches can gain the starts their cases call. |
| x86 discovery's register-switch guard search (up to 819 decodes at one site) did not ask the cancel probe, and the read of the slot after a complete 1,024-entry table prefix was counted in no row | **FACTS 30 (published 2026-11-10), task X86-BOUNDS-a — same signatures, same decisions**: the search asks the probe once per stride of decodes, and a cancel ends it as a cancel ends the rest of the build; an uncached slot read after a complete prefix (a cached one is answered without a read) is counted in a new row of `X86DiscoveryTrace::bounds`, `dispatch_lookahead_reads`, never refused, whose limit is the relation-visit limit over 1,024 and holds by construction. No start, reason or rule moved. | A cancel is answered inside the longest search too, and every slot read is in some row. | Nothing. A reader of the trace's bound rows sees one more. |
| x86 discovery's production-only work bounds (instruction visits, relation visits, relation entries, proposals, dispatch-slot reads) were taken over the decode budget, 4 × the declared code + 1 MiB, so a file of a few KB declaring 64 MiB of `.text` earned 333 M instruction visits | **FACTS 30 (published 2026-11-10), task X86-BOUNDS-M2 — same signatures, a cut where there was work** (no baseline move): they are taken over the smaller of the decode budget and the same formula over the code the image backs. For X executable bytes present (a file's raw data, a dump's captured pages), instruction visits are at most 25X + 1,966,080, relation visits 21.25X + 1,671,168, relation entries 5.3125X + 417,792, proposals 1.25X + 98,304, dispatch-slot reads 0.3125X + 24,576. That basis is min(decode budget, 20 × backed code bytes + 1,572,864). In the same task the pre-read of an `FF 24` table takes one relation unit per slot it replays, as the walk's dispatch does. A bound reached is a local cut named in `PE0370`, as before, but the cut can now land earlier: an input whose declared code far exceeds its bytes, or that replays a table many times, gets a smaller map than before, and its fingerprint follows. The committed fuzz seed `zero-fill-reentered-by-every-root` (8,704 bytes) did 60,945,501 instruction visits before and is cut at 2,004,480. The shared decode budget is unchanged, and on every image of the equality sets no limit moved (the statement and its measurement are on `x86_work_basis` in `rdex/src/limits.rs`). | Work follows the bytes an image holds, not the code size its headers declare. | Nothing for a real image. A hostile image that declares far more code than it holds is cut sooner, by name. |
| On real dump modules, x86 discovery cut work that the development rows never needed: `d3dx9_40.dll` and a game client's `L2.exe` on instruction visits, the NVIDIA user-mode drivers `nvd3dum.dll` and `nvgpucomp32.dll` and a game `Engine.dll` on relation visits, so part of each map was `NotJudged` (`PE0370`, 50 of 72 cut instances over the 2,574 32-bit dump modules of that day; the same cuts before X86-BOUNDS-M2) | **FACTS 30 (published 2026-11-10), task X86-DUMP-BOUNDS — same signatures, more of the map judged** (no baseline move): each production-only work limit is now the smallest of its constant, its own share of the decode budget and its own share of the held basis (20 × backed code bytes + 1,572,864). The budget shares and two constants were re-derived from the dump corpus with every limit lifted, twice its largest figure: instruction visits 190/64 of the budget (80/64 before) and at most 465 M (333 M), relation visits 1130/64 (68/64) and at most 2,966 M (282 M), relation entries 19/64 (17/64), proposals 9/64 (4/64). Of the held shares only relation visits' moved, 68/64 → 228/64, so a file holding X code bytes is held to 71.25X + 5,603,328 relation visits (21.25X + 1,671,168 before); its other per-byte bounds are M2's. No limit falls anywhere, so no image is cut sooner; the equality sets' decisions are unchanged. A `PE0370` summary prints these limits, so its text moves on every x86 map. On the equality sets that is all that moves, by those numbers alone: those images' facts and fingerprints do not. A map of a large real module can grow, and its fingerprint follows (last column). Three kinds of cut remain on the corpus (2,882 modules, 23 folders), none on a production-only bound, each pinned by module instance in a local record that `tests/x86_dump_headroom.rs` holds exactly: 29 instances of the per-walk 1 MiB ceiling (`MAX_FUNCTION_DECODE_BYTES`, the laboratory's) in packed game modules; 51 of the 1,024-entry jump-table ceiling (`libcef.dll`, `nvd3dum.dll`, `nvgpucomp32.dll`), which stops the owner's walk as well as the table, so it costs more than the entries past 1,024: `nvd3dum.dll`'s 6 cut tables cost about 3,933 of 40,000 functions, measured against a scratch build that walks on, and `libcef.dll`'s 52 about 731 of 464,714; and 19 of the SCC allowance, every one `nvgpucomp32.dll`, **whose map stays incomplete**: discovery stops in round 4 and the map holds about half the module's functions, an estimate; ground truth is not available. The reference, a build with 64 times the work limits and the SCC allowance lifted, found 113,285 functions against the map's 70,337, at about 80 times the time on a loaded host, and it is itself cut. Byte evidence says its extra starts are real, and proxies put the cut map at 42-57% coverage. `NotJudged` cannot size the gap: the map's 31,394 candidates are fewer than the 43,155 starts the reference adds, so at least 11,761 of those are not even candidates. **What a consumer sees:** The completeness cuts (`PE0115`, `PE0372`, `PE0373`, `PE0375`, `PE0376`) mark a partial map. PE0377 instead marks precision uncertainty: the map is not cut by this diagnostic, but some accepted starts are in doubt. A severity filter on `Severity::Degraded` receives both; the code distinguishes them. `PE0115` is a discovery ceiling: a walk at the 1 MiB ceiling, a walk not made or the image's decode allowance spent with the work unfinished, the candidates capped, any local work cut (the production-only bounds, the retained-bytes ceiling, a failed invariant check), the SCC allowance (`SCC work used/limit, cut=true`), or an EH4 table that reached its 64 records. There Degraded means completeness not established, not proof that records were omitted: without a count, a table of exactly 64 reads the same as a longer one. `PE0372` is an anchored scope table refused, or the image's scope allowance spent. `PE0373` gives the count of cut jump tables and the first of them. `PE0375` is the 64 rounds ended with no unchanged round. `PE0376` is no usable relocation directory, so discovered entries stay candidates. On the corpus today that means `PE0115` and `PE0373`; one module converges at exactly round 64 of 64, so `PE0375` is one round away there. A PE32 image whose Guard CF table is refused has no discovery at all: `PE0091` (Degraded) and a `PE0370` note say so. `PE0370` is a Note: its `ceilings:` list has no field for the SCC allowance or a jump table and stays quiet on both (`local work=false`). Only its later work note says `SCC work=…, cut=true`, and its table count sits before the list. Read it for figures, never as a sign the map is whole. No code says how much is missing. `X86DiscoveryTrace` gains `long_walks`, `long_walk_starts`, `jump_table_cuts` and `jump_table_cut_starts` (additive; the struct is `#[non_exhaustive]`; each list keeps the first 64, the count is exact), and `bounds` a row `invariant_checks`, used 1 of a limit of 0 when an invariant check failed, the one local cut no other row carried. | A real module that holds its code should be judged whole; a bound that binds there is a calibration that missed a shape, not a defence. | Maps of large real modules (drivers, game clients) can grow: functions that were `NotJudged` are judged, and their fingerprints follow. A map costs more, measured against a base that cut earlier, so the base did less work: `nvgpucomp32.dll` (54 MB of code, about 1.48 G relation visits before the SCC allowance stops it) takes 3.5 times the whole-process peak, 0.6 GB to 2.2 GB, and 6 times the wall; `nvd3dum.dll` 6.2 times the wall at the same peak; `L2.exe` 4.1 times the wall and 1.13 times the peak for an identical start set (506 functions): the module that set the visit share gained no start. Walls are indicative, on a loaded host. The worst whole-process peak measured is 2.42 GB (`libcef.dll`, unchanged), a measurement on these modules and not a guarantee. Size a worker for that, and treat completeness cuts (`PE0115`, `PE0372`, `PE0373`, `PE0375`, `PE0376`) as a partial map. Also filter on precision uncertainty (`PE0377`): some starts are in doubt even though this diagnostic does not cut the map. A severity filter on `Severity::Degraded` gets both. `PE0370` is accounting; a filter on only two cut codes misses other cuts. |
| A map cut by its work limits, `nvgpucomp32.dll`'s above all, had no path to more depth: the limits are fixed for every caller | **additive, FACTS 30 (published 2026-11-10), task X86-DUMP-BOUNDS, the owner's fallback A+ of 2026-11-06 — one new item in `rdex::facts`, default unchanged** (no baseline move): `FunctionMapOptions::with_x86_work_scale(scale)` and `x86_work_scale()`, `rdex::limits::MAX_X86_WORK_SCALE` (64, also in `rdex::facts`) and `X86DiscoveryTrace::work_scale`. It is on `FunctionMapOptions` only: `PeSymbolizer`, the census and the data map build at the default. The scale is held to 1..=64 (below is one, above is 64, and the getter says which was taken). It multiplies, as a set, instruction visits, relation visits, relation entries, proposals, dispatch-slot reads and the SCC allowance, each after its constant and its shares are taken. Nothing else moves: the retained-bytes ceiling (4,969,177,298 bytes), the decode-cache allowance, the shared decode budget, the candidates, the per-walk 1 MiB, the 1,024 table entries, the 64 EH4 records and the 64 rounds. So a scaled run that would hold more refuses by name (`retained_bytes`, `PE0115`), and every other cut is a Degraded diagnostic as at the default. That ceiling bounds discovery's counted retention, not the process: discovery may hold 4 MiB more uncounted (`X86_UNCOUNTED_BYTES`), and what the caller holds, the image's backing, the other maps and the allocator's own retention are outside both. `PE0370` ends `caller work scale=N` on a scaled map and its limits are the scaled ones; `PE0115` prints the SCC share as `N*32*(V+E+1)`. Without the call, and at a scale of one, the limits, the map and every diagnostic are the default's. | Fallback A+ of the owner's ruling: the relation-speed laboratory's stop rule fired, so the cut stays declared and a consumer analysing off-line can pay for depth. Time, not memory, is the constraint. | Nothing unless you want it. **What it buys, on the measured module** (`nvgpucomp32.dll`, loaded host, walls indicative): 70,337 functions at 1x; 83,810 at x4 in 411 s; 113,285 at x64 in 6,388 s, **and that map is still cut** (relation visits, `PE0115`). **Memory:** no process peak was measured through the option. 2.17 GB (1x), 2.34 GB (x4) and 2.55 GB (x64) are process peaks from earlier runs that predate it, the last two scratch probes with the limits lifted by hand; 2.87 GB is the option's x64 run's counted retention, a different quantity from a process peak. The 2.42 GB worst measured at the default does not carry over to a scaled run, and nothing here is a whole-process guarantee: leave a worker room for the counted ceiling plus `X86_UNCOUNTED_BYTES` plus everything outside discovery, and measure your own peak. A build with a probe frees large blocks on the reaper thread, and that adds no term: while discovery grows, a block leaves the count only after the reaper has freed it. The build waits for that, asking the probe, so a slow reaper costs time and never memory (measured: 131.5 ms of a 60 s `chrome.dll` build). A cancel ends allocation rather than being counted: from the ask that says true, no retained count rises or falls and nothing counted is made, whatever the reaper still holds, and no pass that makes a list as long as the nodes, the round or the bodies is entered: node order, judgement, next-walk list, a cut round's rollback, output rows, the trace's rule copy. What still runs is a relation query pass as far as its next ask, one list a query made and freed, and the way out: empty output lists, the trace, diagnostic text, the reaper's boxes. Measured on synthetic inputs only, at every ask of three shapes: a rise of at most 24,128 B in live bytes. What a cancelled build held, and the last of a finished build, go to the reaper once nothing in discovery grows: a next call does not count them, so leave room for one build's retention in flight if you cancel and start again at once. A probe that panics reaches your `catch_unwind`: the unwinding neither waits nor asks the probe again. **The caller owns the time:** nothing bounds a scaled build's wall but the scale, so give it a cancel probe (`with_cancel`). **Cancellation, what was measured:** release, one build per process, the longest stretch with no ask on any thread, its CPU part, on a shared host (mean whole-machine CPU 24-41%, peaks to 100%). **Before this fix the 100 ms did not hold at the default scale on a real module:** `Engine.dll` 453 ms (444 ms CPU), the sort of one sync's conflict rows, and 100 ms beside it; `chrome.dll` 94 ms; `nvgpucomp32.dll` 56 ms, and 101 ms (84 ms CPU) at x4. What moved them: a sync's lists now grow, sort, merge and free under asks, a query's visits share one ask count (a query made its own stride, so one shorter than the stride never asked, however many a pass made), the round's R4 pass asks, and the sorts of lists that scale with proposals, nodes or relocated words ask too. The sorts are in place, so nothing is added to what the retained-bytes count knows. A build without a probe has nothing to ask, so it keeps the standard sort and the allocator's own growth. No limit, decision, counter or charge moved: the equality sets are exact (616 of 616, G4 140 of 140) and every bound row and start set of the modules below is unchanged. **Now, on the final code, one run each on the shared host (mean whole-machine CPU 9%, peaks to 88%):** `Engine.dll` 5.3 ms, `nvgpucomp32.dll` 9.1 ms, and 8.2 ms at x4, a run of 542 s, `nvd3dum.dll` 4.0 ms (17 ms before), `chrome.dll` 31.6 ms, `libcef.dll` 26.0 ms warm. At scale 64 on the hostile seed (`function_map_at_maximum_work_scale_stops_within_100_ms`, with `parallel`, three runs, 150,121-150,128 asks): largest gap 0.97-1.11 ms (53-57 ms before), worst cancel 0.29-0.39 ms (14.4-18.3 ms before a cancel ended the round at once). The last ask to the return is 0.06-6.9 ms. **One stretch is still over 100 ms, and rdex cannot ask inside it:** on `libcef.dll` through `of_mapped_memory_with`, a single `MemoryTrait::read` of the caller's dump-folder snapshot took 209-520 ms (208-303 ms CPU), and 466 ms (197 ms CPU) on the final code, and a second build on the same snapshot does not pay it. It is one call into the caller's memory, so no stride reaches it; the cause within that read was not timed separately, and a snapshot's first read inside a module may make that module's one disk-image search. If cancel latency matters on that path, warm **the same snapshot** before the cancellable call: `ProcessSnapshot::module_file` or `resolve_files`, or read that module's pages through the same memory view. An unrelated first header read need not warm it. The measured warm result is for that snapshot: a new snapshot pays again, and nothing here is a once-per-process promise. **What bounds the rest:** the operation an earlier figure here left out, the sort of a support pass's candidates, holds up to twice the node population, not a walk's rows, and at that maximum shape (2,097,152 ids, every node changed and dirty, sorted through an address lookup) it took 146-159 ms in one call. It now asks: largest stretch 0.21-0.28 ms at that shape, in 361-400 ms of work, a cost only a call with a probe pays. The sorts left as one library call are a walk's rows, at most 1,048,576 because a walk stops at 1 MiB (53 ms on a busy host), and lists of at most the node cap: the sort inside `Nodes::order`, 78-84 ms at 1,048,576 ids on a stand-in row, the slowest (a proxy for that sorting part: the whole function, with its split and merge on real nodes, was not timed), then plain address lists at 13-14 ms. Neither shape is scaled by the option. These are measured shapes on one busy host, not bounds on every host. The largest stretch left on a real module is `chrome.dll`'s 31.6 ms on the final code; an earlier run's 38.5 ms there lay between the last relocation site and the first metadata ask, the final run's stretch was not located, and the 64 ms an earlier version of this row gave was an estimate for a different stretch, not an upper bound. Not measured: the build without `parallel`, any real module above x4, and SCC work, proposals and slot reads at scale 64 (the seed spends almost none). So 100 ms of CPU-backed work is what was measured on these modules, apart from that one read; it is not a proof for every input. A scaled map's functions differ, so its fingerprint does: key any cache on the scale too. The extra starts have no ground truth on that module; their precision is unmeasured. |
| On PE32 without a usable Guard CF table, a relocated pointer in read-only data can name a local dispatch case label after a saturated table or a register dispatch whose guard was refused | **additive diagnostic, FACTS 30 (published 2026-11-10), task X86-TABLE-TAIL** (no baseline move): `PE0377` (`X86_DISPATCH_LABEL_STARTS`, Degraded) gives the count and first RVAs of accepted starts whose only source is such a relocated pointer. Decisions, walks, candidates, counters and fingerprints stay unchanged. These may be case labels; their walks can be the only path to real callees, so the starts stay. **Case-label starts remain an open known defect.** | Tables in executable sections never enter this pointer source. A successfully read Guard CF table prevents sole relocated admissions; a refused Guard CF table disables discovery with its own diagnostic. The full non-held-out PDB audit covered 308 rows, cut and uncut: 6 qualifying false starts / 1,503,635 reported (0.000399%), all six on one uncut clang incremental-link qjs row (6 / 2,264 = 0.265018%). The cut-bearing PDB audit found none attributable to unread tails; the dump builds lacked PDB truth and are not a precision proof. These are observations on the audited corpus, not a bound for other images or unseen dispatch shapes. | Filter diagnostics on `PE0377` when function-start precision matters. The source-built 1,104-case clang regression deliberately pins 80 false labels and 81 true starts with this warning. The larger clang matrix has thousands of false labels; MSVC tables in executable sections are immune to this source. An unrecognised dispatch may still be silent: absence of the warning does not establish precision or completeness. |
| x86 discovery with type recovery (`FunctionMap::of_with_type_recovery_with`): a vtable slot that is an incremental-link trampoline (one direct `E9` jump) becomes a known seed, and a seed is not forwarded through its jump, so the trampoline's destination is never admitted. The same early stop holds for the other seeds (exports, Guard CF, the entry point) | **declared defect, FACTS 30 (published 2026-11-10), task X86-SEED-FORWARD — not fixed in FACTS 30; its fix lands after FACTS 30** (no baseline move, no signature change): on the incremental-link rows of the D1 equality set 1,398 destinations are not published with type recovery, 1,383 of them procedure starts the PDB names and 15 deleting-destructor thunks, 1.02 points of recall on that door. The trampoline itself is published, with its `VtableSlot` evidence and its class and slot name; no name a map supplied is lost, and no wrong start is involved. Published main (FACTS 29) publishes none of the 1,398 either, with or without type recovery, so this is no regression against published behaviour: it is new x86 work in which the plain door forwards the pointer to the destination and the type-recovery door does not. A fix was measured and is not landed: an entry whose first instruction is a direct `E9` owns that instruction only. It brought back all 1,398 with no start lost and none wrong, but it moved ownership accounting on a row with an unreached thunk seed (starts and fingerprint equal) and left one consumer module at 0.50014 of its relation-visit limit, past the 0.5 line set for it in advance. The reference after FACTS 30 must allow accounting to fall on rows with a thunk seed and must settle that line. | Enabling type recovery must not lose starts, so this is a defect, not a rule. Its fix did not pass the checks fixed before it was run, so FACTS 30 declares the defect instead of shipping it silently. | Nothing required. Where the type-recovery door's starts matter, decode the trampoline yourself: destination RVA = trampoline RVA + 5 + the signed 32-bit displacement after `E9`. That recovers the address, not a `Function` or its evidence. |
| x86 discovery replayed up to a register switch's proven bound of cached slots at every relocated site of that switch, charged to no work bound | **FACTS 30 (published 2026-11-10), task X86-L1B-L3 — same signatures, a cut where there was work** (no baseline move): each replayed slot takes one relation unit and one probe stride, as a table read does; a refused unit is the named local cut (`PE0370`), so a replay-heavy image can reach the relation bound earlier and get a smaller map, with its fingerprint following. On the equality sets the charge moved `relation_visits` on 10 images and no bound binds. | Repeated work on one table is now inside the relation-visit bound. | Nothing for the images measured. Where `PE0370` names a relation-visit cut, the map stopped there. |
| `PeSymbolizer::without_x86_discovery` asked after a resolution left every module already analysed with the map discovery built, so a cache served maps of both settings | **FACTS 30 (published 2026-11-10), task X86-REVIEW-D-FIXES — same signature, other behaviour** (no baseline move): asked after a resolution, it forgets everything analysis built and marks every module unanalysed, so the next resolution in each module analyses it again under the opt-out. Asked before the first resolution it behaves as before. Pinned by `rdex/tests/x86_optout_doors.rs`. | The opt-out means one setting for the whole symbolizer, whenever it is asked. | A consumer that opts out late pays one re-analysis per module and gets opt-out maps from then on. |
| `virtual_unwind` refused a frame the host unwinds, and `epilogue_at` read a `bnd` jump as a body | **FACTS 30 (published 2026-11-10), task FRAME-FACTS-OUTSIDE — same signatures, other answers, one `WalkStop` variant** (no baseline move for this row, the `Frame` field in the next row is the one that moves it; `WalkStop` is `#[non_exhaustive]`, so `VolatileFrameRegister` joins it without a break and no census item moves). **`epilogue_at`, and so `virtual_unwind`:** one `f2` before any terminator is an epilogue where the bare terminator is, as the host reads it: `f2 eb`, `f2 e9`, `f2 ff 25`, `f2 48 ff /4` and `f2 f3 c3` join `f2 c3` and `f2 c2`, and a jump's target counts the prefix. `Terminator` has no new variant: a `bnd` jump answers `JmpRel8`, `JmpRel32`, `JmpRipRelative` or `JmpIndirectRex`, and `f2 f3 c3` answers `PrefixedRet { prefix: 0xf3, .. }`. Found on `Windows.Media.Protection.PlayReady.dll`'s entry 9087. **`virtual_unwind`:** `UWOP_SET_FPREG` with `FrameRegister` zero (`.setframe rax, 0`, 14 functions each of `quartz.dll` and `mfperfhelper.dll`) no longer fails: `Rsp` comes from `Rax` less `16 * FrameOffset`, and the establisher frame stays the incoming `Rsp`, both as the host does on the context it is given, so corrupt unwind data can now steer `Rsp` through a readable `Rax` where it was refused. **`call_stack`:** the first frame unwinds so, on the thread's own `Rax`. Past it no unwind restores a volatile register, so a frame whose unwind reads one stops the walk, on that frame, with `WalkStop::VolatileFrameRegister { register }` (`PE0072`) instead of giving an `Unwound` frame off what a callee left: stricter than the host's own loop, and the opt-in scan goes on from it as from any stop. It stops only where the frame rests on the register (`SET_FPREG` replayed, a `lea rsp` off it, a save read off a frame set on it), and for `Rcx`, `Rdx` and `R8`..`R11` as for `Rax`. **Exception dispatch:** `rdex::winapi`'s search and unwind passes end at such a frame by name, at any depth. For `FrameRegister` zero that is what they did before this. **For a nonzero volatile frame register it is new, and a loss:** a frame set on `Rcx`, `Rdx` or `R8`..`R11` used to unwind off the context's register, and with the right value in a first frame its handler ran and could continue; now the search ends before that handler and `RtlUnwindEx` fails by name. A frame that finds its caller without the register but takes its establisher frame from it (a chained fragment that replays no save) is refused where that value is used: the search goes past it when it has no handler and ends at it when it has one, the unwind pass ends at it either way because it compares every frame to `TargetFrame`, and a `call_stack` walk goes through it. `rdex::winapi::Frame::establisher_frame` of such a frame with no handler is what the context held, a record and no more, and `Frame::establisher_read` says so (the next row). The reason: the host's dispatcher does not take the register from the context. With the right value in `Rcx`, `Rdx`, `R8`, `R9`, `R10` or `R11`, and on that chained fragment, its outcome changed from process to process, every row of 24 processes had access-violation deaths, and no filter that returned was handed the frame: 65 returns and 127 deaths over the eight rows, against 12 of 12 handed it with no frame register (Windows 10.0.26200, the tables in `rdex/tests/seh_host_oracle.rs`), so there is no answer to reproduce. Those rows are one fault shape and one right value per register: refusing every other shape and value is a conservative policy, not a measurement. A guest's own `RtlVirtualUnwind` call gets the host's operation. **`frame_facts` is unchanged:** those functions stay `PE0323`, since the host reads their saved XMM registers off the body's `Rsp`, which they move, so no slot is a fixed distance from the entry. **`Unwound::restored_from` says more than the host:** it names the slot of a `UWOP_SAVE_NONVOL_FAR` register, for which the host writes no pointer; a guest's `ContextPointers` does not, the shim now leaves that slot alone as the host does. **A new refusal:** `epilogue_at` reads at most 64 `pop`s in a row (`MAX_EPILOGUE_POPS`, crate-private) and refuses past that by name, where the host's scan has no bound and unwinds a run of 65: a run of `58` cost a read per byte for every frame that reached it. 64 is a measured work policy, not a rule of the format. The longest run in `.pdata`-covered code of System32 is 13 (`msftedit.dll`, 2026-11-06) | a change of answers only: nothing to do unless you pinned one of these refusals, read `Terminator` as the only sign of a `bnd`, match `WalkStop` with a `_` arm you would rather name, or run a guest through a frame on a volatile register, whose dispatch now stops by name |
| `rdex::winapi::Frame` built by a struct literal; its `establisher_frame` read as a recovered frame whatever it came from | **FACTS 30 (published 2026-11-10), task FRAME-FACTS-OUTSIDE — declared break:** `Frame` gains `pub establisher_read: Option<u8>`, the volatile register `establisher_frame` was taken from, by encoding number. It is `Some` only on a frame with no handler that the search went past, and then `Display` says `establisher 0x5151 (untrusted: what the context held in volatile register 1, rcx; not a recovered frame)`. | The search goes past such a frame, so its value reached `Dispatch::Unhandled` and `UnhandledException` as an ordinary establisher, and no field told it from a recovered one. `Frame` is not `#[non_exhaustive]`, so the new field is a break: the baseline moves to `7b5485bb` under §5. Outside the facade, so no `~` line and no item count moves; `rdex::facts::Frame` is `call_stack::Frame`, another type, unchanged. | Nothing today: a read-only grep of VectRE's Rust source at `05322590` on 2026-11-06 found no `rdex::winapi`, no `UnhandledException`, `last_unhandled` or `take_unhandled_exception`, and no struct literal of this type. A reader of these reports checks `establisher_read` before it uses `establisher_frame`. |

## 1. What to use, by job

### 1.1 Opening a minidump (`rdex::MinidumpLoader`)

```rust
let loader = MinidumpLoader::load(path)?;                 // 'static; owns the mmap
let loader = MinidumpLoader::load_native_view_of_wow64(path)?; // the 64-bit half of a WOW64 dump
loader.get_architecture()            // X86 | X64 | Arm64
loader.list_modules()                // Vec<(name, base, size)>
loader.find_module_for_address(va)   // Option<ModuleHit { name, base, offset }> — offset = va - base, in a field that says so (wave 5 T7, your item 5; it was an unlabelled (name, base, u64) tuple and the u64 was easy to read as list_modules' size)
loader.captured_ranges()             // Vec<(start, end)> — what the dump really holds
loader.protections_are_synthetic()   // true = no MemoryInfoListStream; every protection is a guess
loader.guessed_protection_regions()  // exactly which ranges were guessed
loader.thread_ids() / loader.main_thread_context() / loader.get_thread_context(tid)
```

**New since 2026-09-18 — read these before inventing them yourself:**

| Accessor | Returns | Oracle it is compared against |
|---|---|---|
| `loader.thread_names()` | `Vec<(tid, String)>` — `SetThreadDescription` names | a dump of a thread this test named |
| `loader.unloaded_modules()` | `Vec<(name, base, size)>` — modules the process had freed | a DLL loaded and freed before the dump |
| `loader.exception()` | `Option<ExceptionRecord { thread_id, code, flags, address, parameters }>` | a dump written under a VEH for a `RaiseException` |
| `loader.get_thread_context(tid)` for the **faulting** tid | the context **at the fault** (from the exception stream), not the one inside `MiniDumpWriteDump`'s frames | `RIP == exception().address`, exactly |
| `loader.thread_info()` (wave 4) | `Vec<ThreadInfo { thread_id, start_address, affinity, create_time, exit_time, kernel_time, user_time, dump_flags }>` — stream 17, needs `MiniDumpWithThreadInfo` | this thread's `ThreadQuerySetWin32StartAddress` and `GetThreadTimes` |
| `loader.dynamic_function_tables()` (wave 4) | `Vec<DynamicFunctionTable { min_address, max_address, base_address, function_table, entries }>` — stream 13, the tables the process registered with `RtlAddFunctionTable` (JIT'd code's unwind data) | two tables the oracle registered; the `RtlLookupFunctionEntry` shim consults them for a pc in no module |
| `loader.system_memory_info()` / `loader.process_vm_counters()` (wave 4) | `Option<SystemMemoryInfo>` / `Option<ProcessVmCounters>` — streams 21/22; fields a flag bit gates are `Option`s | `GetSystemInfo`, `GlobalMemoryStatusEx`, `GetProcessMemoryInfo` read before and after |
| `loader.handles()` (wave 4) | `Vec<HandleEntry { handle, type_name, object_name, attributes, granted_access }>` — stream 12, needs `MiniDumpWithHandleData`; **`install_windows_environment` seeds the object table from it**, so a `HANDLE` the dump's memory holds resolves to its kind and name (Event/Mutant/Semaphore modelled — seeded unsignalled/unowned/0, the dump carries no state; every other type is a foreign object: `CloseHandle` succeeds, a wait fails naming the type) | an event, a mutex and a semaphore the oracle created, against `NtQueryObject` |
| `loader.token()` (wave 4) | `Option<TokenInfo { token_id, token_handle, user_sid, user_attributes, groups, … }>` — stream 19, needs `MiniDumpWithTokenInformation` | `ConvertSidToStringSidW(GetTokenInformation(TokenUser))` |
| `loader.misc_info()` (wave 6 T8, item 23) | `Option<MiscInfo { size_of_info, flags, process_id, create_time, user_time, kernel_time, processor_max_mhz, processor_current_mhz, process_integrity_level, process_execute_flags, protected_process }>` — stream 15; every field `Some` only when `Flags1` carries its bit **and** `SizeOfInfo` reaches it; the times are **seconds** (`time_t` / whole CPU seconds), not `FILETIME`s | `GetCurrentProcessId`; `GetProcessTimes` before and after the dump |
| `loader.comments()` (wave 6 T8, item 23) | `(Option<Result<String>>, Option<Result<String>>)` — `None` absent, `Some(Err)` present and not text (**changed in fix round 1**: it was `(Option<String>, Option<String>)`, and a comment that failed to decode read as absent); streams 10/11 (`CommentStreamA`/`W`), to the first NUL; the A one must be UTF-8 (its code page is not recorded), a named `Err` otherwise | round-tripped through `MiniDumpWriteDump`'s `UserStreamParam` |
| `loader.module_image_from_disk(&ModuleInfo)` / `module_image_from_disk_with(&m, &DiskImageOptions)` (wave 6 T8, item 19) | `Result<Option<PeImage>>` — the recorded path **only when it is drive-absolute** (a UNC, device, NT or relative path from the dump is refused by name, `PE0077` — the dump is input and `\\host\share` would open a network share; `DiskImageOptions::any_recorded_path(true)` opts in), then local symbol stores (`DiskImageOptions::store`, `_NT_SYMBOL_PATH`'s local dirs) under the **image** key `<name>/<TimeDateStamp:08X><SizeOfImage:x>/<name>`; accepted only when `TimeDateStamp`, `SizeOfImage` and (both sides having one) the `RSDS` GUID/age match the dump; mapped with `load_at(module.base)`; `image.source() == ImageSource::Disk`. The `_with` form returns `Diagnostics` (`PE0070` not found, `PE0071` a file passed over by identity); since task R27 its `Err` is a typed `DiskImageRefusal` under the `anyhow`, and `DiskImageOptions::default()` is `DiskImageOptions::new()` (`_NT_SYMBOL_PATH` included, the view's search) | `ntdll.dll` from disk: its `.pdata` == `read_pe_exception_directory_from_memory` on a full dump, its `.text` byte-equal, at the module's (relocated) base; every module of a normal dump found |
| `loader.memory_with_disk_images()` (wave 6 T8) | `DumpWithDiskImages` — a `MemoryTrait` that answers from the dump and, for an uncaptured page inside a listed module's **headers or non-writable sections**, from that module's disk image (loaded on first need), with the section's own permissions. **Never `.data`, `.bss` or the IAT** — the file's bytes there are the image before the process ran, so those pages stay unmapped, as in the dump. **Use it for `.pdata`/exports/code of system DLLs in a `MiniDumpNormal` dump**, which captures no module pages (only a 256-byte window around each parked thread's rip — measured). Since task R26.3 (your R26.3; additive, facts version unchanged: a behaviour change of a trait method on a type outside the facade) its `stretch_at` answers `Absent { end }` where neither the dump nor a disk image holds the address, `end` being the next captured range or the next served range or module boundary, whichever comes first. It used to answer `Unknown` everywhere the dump had no capture, so a stretch walk over a module with no header page stopped at the module's base. `Absent` means unreadable through this view, not unmapped in the process: an uncaptured `.data` page is `Absent`, and so is every uncaptured byte of a module with no disk image. The view keeps "no image" for its life whether the loader answered `Ok(None)` or `Err`; `module_image_from_disk_with` says why a module has none (fix round 1, M4). `Held { end }` where a disk image serves. The rule between the two: `Absent` wherever the captured ranges, the module list and the module's disk image settle it (the image is loaded to answer, as a read would load it), which is every address today; `Unknown` only where the dump's own view answers neither. Each call is O(log n) over captured ranges, modules and one image's served ranges; a module walk takes one call per stretch (measured on this host: 12 modules, 17.5 MB held and 270 KB absent in 139 stretches, every byte of it checked by a read). `next_held_after` is no longer needed for this. Since task R27 (facts version 15) the view keeps its one search's answer per module, typed: `disk_image_outcome(base)` — which file and how it was checked, or why there is none — and `disk_image_outcome_if_searched(base)`, which does not search (§0's R27 row) | the call-stack oracle walks a normal dump through it; since R26.3 it also walks every module of that dump by `stretch_at` and reads every byte |
| `loader.call_stack_of(tid, max)` / `crash_call_stack(max)` / `thread_stacks_all(max)` / `crash_summary()` (wave 6 T8, item 21) | `Vec<Frame { rip, rsp, module: Option<ModuleHit>, function: Option<(begin, end)>, how: FrameKind, stop: Option<WalkStop> }>` — `how` is `Context` / `Unwound` / `LeafReturn` / `ScannedReturnAddress` (only with `CallStackOptions::scan`, never by default); **the last frame's `stop` says why the walk ended** (`EndOfStack`, or a `PE0072` stop: `NoFunctionEntry`, `TableUnreadable`, `UnwindFailed`, `ReturnAddressUnreadable`, `StackDidNotMoveUp`, `VolatileFrameRegister`, `LeftTheStack`, `MaxFrames`). `crash_summary()` → `Option<CrashSummary { record, thread_id, frames, faulting_module, faulting_function }>` is the one call for "where it crashed". `loader.call_stack_of_with(tid, &CallStackOptions)` takes the options (the scan). A table you hand in (`UnwindTables::insert`, which now returns `Result`, or the `call_stack` closure) must be sorted and non-overlapping (`rdex::check_table`), or it is refused by name. Lower level: `rdex::call_stack(memory, &dyn ProcessTrait, &ThreadContext, tables, dynamic, max)` and `call_stack_with(.., &UnwindTables, .., &CallStackOptions)` (`UnwindTables` is `Send + Sync`, share it in an `Arc`). **x86 (task x86-call-stack B.1, additive, FACTS unchanged):** a 32-bit context is walked by a validated `EBP` chain, not refused: each link needs `EBP` 4-aligned, at or above the frame's `ESP`, both slots on the thread's stack, the saved `EBP` climbing, and `[ebp+4]` in a module right after a `call` instruction; frames found that way are `FrameKind::FramePointerChain`, and `FrameKind::is_heuristic()` is true for it and for `ScannedReturnAddress` (show such frames as likely, not proven); new stops `WalkStop::FramePointerInvalid { ebp, reason }` (a zero `EBP` in the thread's own context is this, never `EndOfStack`: code without a frame pointer can hold zero there) and `WalkStop::NotAfterACall { address }`; a zero saved `EBP` is `EndOfStack`; `CallStackOptions::scan` reads 4-byte slots on x86; `Frame::rsp` is `ESP` there. The chain is heuristic in both directions: in code compiled without frame pointers (`/Oy`) a stale `EBP` can make it skip callers silently while every link still checks, and a leftover saved-`EBP`/return pair can yield a frame that is not a caller; the checks narrow both, they do not exclude them. Show these frames as likely, never as proven; a walk that cannot continue ends in a named stop. **A proven first frame:** when the thread's own context stands on a near `ret` (`ret`, `ret imm16`, `rep ret`: the frameless system-call stub a waiting thread is parked in), `[esp]` is where it returns by the instruction's definition, taken as the caller only when it directly follows a `call` (`push target; ret` is a jump), `FrameKind::LeafReturn` (now also on x86; not heuristic), ESP `esp + 4 + imm16`; only the context frame, whose registers are exact. **Callers from the code's stack height (additive, task x86-call-stack 1.4, FACTS unchanged):** below a frame whose `ESP` at its call site is known (the context, a `LeafReturn` frame whose function returns with exactly that `ret N`, a `FramePointerChain` frame, where it is as exact as the chain, or one of these), the caller is computed from the code, two ways. *From the entry:* the walk looks up the stack for a return address that directly follows a `call` whose target the bytes give (`call rel32`, `call [abs32]`, `mov r32, imm32; call r32`), decodes that target, the caller's entry, along every path to the frame's call site (joins and loops to a fixed point), and takes the slot only when `ESP`'s height there, or `EBP`'s when `EBP` is exact and every path makes it the frame pointer, puts the return address exactly in it. *Forward:* every path from the call site is decoded to its `ret`s, and the slot is taken when they all read the return address from one slot, which holds a return address right after a `call`; this needs no entry, so it covers virtual calls and callbacks. Callees are summarised from their code, never by name, including what they do to `ESP` and `EBP` (MSVC's `__SEH_prolog4`/`_EH_prolog3` and their epilogues), and the WoW64 system-call stub is followed through its transition. Frames found either way are `FrameKind::StackHeight`, `Frame::rsp` the slot plus 4, the caller's `EBP` read back from where the code saved or restores it (zero when not known). A path whose effect on `ESP` cannot be stated carries an unknown height that makes the answer "not proven" rather than leaving the path out; where it is not proven the chain is used as before. **Heuristic** (`is_heuristic()` is true): a `switch` jump table's cases are not followed. **Measured 2026-12-10:** against `StackWalk64` on the x86 host fixture (full dumps), every host frame is found with frame pointers (15/15), without them (14/15, was 9/15) and in MSVC `/O2` code with SEH, C++ EH, a jump table, `_alloca` and `__stdcall` (17/17, was 10/17), precision 1.0; the normal dumps 12/15 and 13/17; a ground-truth oracle (generated programs run in remu64 with a shadow call stack, three seeds of 240,000 stops) finds 80% of live calls with no wrong frame, floored at 79%; a 124-thread game dump walks in about 170 ms. Its work is bounded per walk (`limits::MAX_STACK_HEIGHT_STEPS`, 262,144 decoded instructions, at most `MAX_STACK_HEIGHT_STEPS_PER_FRAME`, 32,768, per frame; callee summaries `MAX_STACK_HEIGHT_CALLEE_DEPTH`, 4, levels deep, each level's answer a function of the memory alone); the fuzz target `x86_call_stack` holds it. **Disk search (behaviour change):** `MinidumpLoader`'s disk-image search (`module_image_from_disk_with`, the call-stack memory, `memory_with_disk_images`) now looks for an x86 dump's recorded `\Windows\System32\` paths under `\Windows\SysWOW64\` first, as `ProcessSnapshot` already did; identity (TimeDateStamp, SizeOfImage) still decides, so the redirect only finds the recorded image where it used to find none | every `rip` and `rsp` equal to the host's own `RtlLookupFunctionEntry` + `RtlVirtualUnwind` walk from the same context, through four hand-assembled `RtlAddFunctionTable` frames, the test's Rust frames, `kernel32` and `ntdll` to the end; return addresses equal to `RtlCaptureStackBackTrace`; every thread of a full dump reaches `EndOfStack`. **x86** (`rdex/tests/x86_call_stack_host_oracle.rs`, `RDEX_REQUIRE_SEH32_ORACLE`, 2026-12-10): a self-built i686 program parked in `WaitForSingleObject` under a callback through kernel32, full and normal dump, against `StackWalk64` with symbols: every frame ours gives is one the host has, in order (precision 1.0 on 4 runs), except the proven `ret` frame `WaitForSingleObjectEx`, which the host walk drops and the fixture witnesses itself (byte at EIP, word at ESP, its count); host frames found 15/15 with frame pointers forced, 15/15 without and 17/17 in MSVC `/O2` code in the full dumps since stack height from code (9/15 and 10/17 before), the normal dumps floored at what was measured; `EndOfStack` on x86 after heuristic frames does not mean the stack is complete; a planted ESP defect reads red |
| `loader.thread_stack_range(tid)` (wave 6 T8) | `Option<(low, high)>` — the captured stack; `high` is the thread's `StackBase` | `GetCurrentThreadStackLimits` |
| `loader.hidden_modules()` / `hidden_modules_with_diagnostics()` (wave 6 T8, item 20; rules changed by task MODSRC) | `Vec<HiddenModule { base, size, evidence: HiddenEvidence }>` — `InLdrNotInList`, `InListNotInLdr`, `UnlinkedFromLdrList { which: LdrList }`, `PeHeaderInRegionNotInList { section_count }` (a page-start `MZ` + `PE\0\0` at `e_lfanew` outside every `MEM_IMAGE` image, judged by the module set's one rule: a module when its own region is executable or an executable row names its allocation — read only where `AllocationBase` is recorded for that image and consistent — or its own address; **data only by the memory manager's account**: every row of its allocation a `MEM_MAPPED` view with no execute bit in `Protect` or `AllocationProtect` (`PE0225` note) — the header's own bytes, which the process writes, never decide "data"; anything else a row holds with nothing executable is **undecided**, reported with `PE0226`, whose message carries the layout as a hint (`file layout: likely a PE file read into a buffer`) and the region type), `ImageRegionNotInList { region, section_count }` (a `MEM_IMAGE` image grouped by headers and region types — `image_runs`, cut at every captured header on a 64 KiB boundary — never by `AllocationBase` alone). **Covered** means a listed base or a listed module's *proven* extent off a 64 KiB boundary, never a claimed range: inside a claim nothing proves, what the memory manager does not decide is named undecided (`PE0230`). **A PE header inside a module's proven extent (two witnesses) and not on a 64 KiB allocation granule is part of that image and is not reported by `hidden_modules`**; one on a granule, or inside a claim only one witness confirms, is judged on its own (and inside an unproven claim, undecided: `PE0230`). Rows at one base are read as one, and a row whose `RegionSize` runs past the next row's base is clipped there; either contradiction is a `PE0234`, the clipped spans named. A `MEM_IMAGE` image spans no further than its own header's `SizeOfImage` when its rows reach past what that allows. **Needs `PEB.Ldr` and the memory-info list in the dump** (`MiniDumpWithFullMemory \| MiniDumpWithFullMemoryInfo`). **The strict door refuses** on `PE0074`, `PE0075`, `PE0076`, `PE0080`, `PE0231` (allocation bases not recorded for some image — every Vex0r dump), `PE0226`, `PE0230` and `PE0234`: its contract is every evidence checked in full; the `_with_diagnostics` form returns the same findings with those as diagnostics. **Bounded** (wave 6 task H1): a memory-info list longer than `MAX_MEMORY_INFO_ROWS` (1,048,576) is not walked (`PE0080`), more than `MAX_HIDDEN_MODULES` (65,536) findings is an `Err` on both doors, the pass over the rows is `O(n log n)`. A module the loader has not initialised (absent from `InInitializationOrder`, `LdrEntry::flags` without `LDR_FLAG_PROCESS_ATTACH_CALLED`, `0x80000`) is not an unlink; the two residuals of that exemption (ntdll; a cleared `0x80000`) concern `InInitializationOrder` alone. Evidence, not a verdict (`PE0073`) | a clean process after `LoadLibrary`+`FreeLibrary`: nothing; a manual map (RWX, or a read-only header with execute-read code, even with that header row's `AllocationBase` forged): reported; a sleep-masked image (mapped layout, all read-write): reported as undecided, strict refuses; a PE file's raw bytes in a private heap buffer: undecided with the file-layout hint (`PE0226`), strict refuses; the same file mapped as a read-only data view: a `PE0225` note; a manual map off the 64 KiB boundary under a listed module's enlarged `RegionSize`: reported, with a `PE0234`; an over-claiming module-list `SizeOfImage` over a manual map: the map still reported; an `InLoadOrder` unlink: exactly `UnlinkedFromLdrList { InLoadOrder }` |
| `loader.module_set()` / `module_set_with(&ReadOptions)` (task MODSRC) | `ModuleSet { modules: Vec<SetModule>, diagnostics }`, sorted by base — the union of every source the dump carries: the module list, `PEB.Ldr` (the presented world's and, where the dump proves its PEB, the other world's; `PE0235` note when it does not), the `MEM_IMAGE` images of the memory-info list, and the header sweep. `SetModule { base, size, provenance: ModuleProvenance (Listed / LoaderList { which } / MappedImageRegion { region } / HeaderSweep { section_count, layout } / InsideClaimedRange { inside, section_count, layout }), header_verdict: HeaderVerdict (MemoryManager / Executable / Undecided), extent: ModuleExtent { claimed, header, allocation, typed: Option<TypedRun> } (is_proven / is_contradicted / why_unproven), name: Option<ModuleName { text, source: ModuleNameSource }>, other_names: Vec<ModuleName> (names other sources give whose file part differs, each with its `source`, and a `PE0233` note; **expected on system DLLs**, whose export directory's internal `Name` often differs from the file name — e.g. `kernel.appcore.dll` exports as `AppCore.dll`, 35 notes over the 32 standard-writer corpus dumps — and kept because the export name is the one witness independent of the writer's `Ldr`-derived lists), bytes: ModuleCapture { captured, header } }`; `by_base`, `all_at_base`, `containing`, `labelled` (the `list_modules` shape), `unconsulted_sources`, `is_complete`; `HeaderLayout` (Mapped / FileLayout / Undecided). Codes `PE0220`..`PE0235`. A claimed extent proves nothing alone (header *and* allocation or typed run); `AllocationBase` is judged per image (`PE0231`, and `PE0232` when most images record it and some do not). Nothing is dropped in silence: an unnamed image is `PE0220`, an undecided header `PE0226`, a header inside an unproven claim `PE0230`. `list_modules` is unchanged | the host loader's modules all `Listed` and named by the stream; manual maps by `HeaderSweep`, named by their export directory; the owner's Vex0r dump: 167 modules, 0 unnamed, one `PE0231`; the 106-dump corpus: every witness truth module held |
| `loader.peb_address()` (wave 6 T8; task PEB-TEB64) | `Result<u64>` — the presented world's PEB (the 32-bit one of an x86 dump), out of a TEB proven by its own `NtTib.Self`, the error a `TebRefusal`; both worlds: `loader.process_environment_blocks()` (§0's PEB-TEB64 row); `rdex::walk_ldr_list(memory, ldr, arch, LdrList)` / `ldr_pointer` / `peb_image_base_address` read the loader lists yourself (cycle-safe, `Blink` checked, `MAX_LDR_ENTRIES`) | through `hidden_modules` |

Rules the loader now enforces (they will surface as errors in VectRE):

- **A dump whose captured ranges overlap is refused at `load`**, naming both ranges.
  VectRE's own `vect-image` applies the same rule — you can drop your copy of
  that check if you route through the loader.
- **Auxiliary streams never refuse a dump.** `thread_names()`, `unloaded_modules()`,
  `exception()` return empty / `None` for a stream that is absent **or unreadable**;
  only the core streams (thread list, module list, memory) refuse at `load`.
- `ExceptionRecord::flags` reads back `0x80` (`EXCEPTION_SOFTWARE_ORIGINATE`) for a
  `RaiseException` — "continuable" is bit 0 clear, not `flags == 0`.

### 1.2 Memory of a dump without copying it (`rdex::MinidumpMemory`)

`MinidumpMemory::new(loader.get_dump())` is a `MemoryTrait` over the **mmap** — no
bytes are copied; every region is a slice into the file. `vect-image` currently
does `region.data.to_vec()` for every range; with §3 you no longer need to.
`MinidumpMemory` is read-only; wrap it in `remu64::memory::CowMemory` for a guest
that writes (the dump stays as recorded, writes land in the overlay).

### 1.3 Running a function out of a dump or a PE (`rdex::FunctionExecutor`)

**Repeatable Win64 embedding smoke (no dump or external project needed).**
The [public consumer test](../rdex/tests/pe_process_test.rs) constructs a PE in
memory and calls it twice with one executor. Build first, then run the named
case under the repo's host lock, from the repo root:

```text
cargo test --locked -p rdex --no-default-features --test pe_process_test --no-run
cargo xtask host-lock -- cargo test --locked -p rdex --no-default-features --test pe_process_test embedding_reset_after_refused_readback_drops_all_frame_outputs -- --exact
```

A successful call does not guarantee its outputs fit your policy. Here
`read_fstring_outputs_bounded(1)` refuses two initialized UTF-16 units;
that refusal does not undo the call. Copy any needed result **before**
`reset_for_reuse()?`. After reset, `return_slot()` is `None`, aggregate
read-back fails, and the previous output-string list is empty. The next call
sees the original PE data and produces only its own results. This tests
call-frame output and copy-on-write isolation, not a full CPU register reset,
timeout policy, minidump compatibility, or throughput.

See the [executable scalar and aggregate example](EMBEDDING.md#call-a-scalar-and-a-structure-returning-function).
A Win64 register-returning call uses `get_return_value()` for an integer.
Only a successful `ViaHiddenPointer` frame publishes a block for
`read_return_struct()` or `read_return_struct_into()`. For Win32 use the callee's
declared cdecl, stdcall, thiscall or fastcall ABI; x64 is a different call path.
Install the optional Windows environment and bind imports only when the guest
requires them. Do not synthesize absent capture bytes by default.

**Reproduce a compiler-built Win64 call without VectRE.** On a Windows host
with the MSVC x64 tools, set `RDEX_REQUIRE_PROBE_ORACLE=1` and run
`cargo test -p rdex --no-default-features --test compiled_win64_consumer -- --nocapture`.
The test builds or reuses the repository's optimized `probe_fns.c` DLL and
prints its path. To run the standalone consumer on precisely that file:

```text
cargo run -p rdex --no-default-features --example compiled_win64_calls -- "<printed DLL path>"
```

This example is for the trusted test DLL only. It opens the file as a
`PeProcess`, not with the host's DLL loader. One `FunctionExecutor` calls two
named exports, resetting its frame between calls. With the first four integers
fixed, changing the fifth from 16 to 17 must change the unsigned result from
331 to 344. Each result requires both a successful call and RIP at the return
address. The check does not require the optional probe oracle, PDB symbols, or
the CLI; it does not test cancellation, timeouts or general DLL compatibility.

For a declared PE import that has no model, a failed owned call can expose
[`rdex::execution_controller::GuestCallFailed`](../rdex/src/execution_controller.rs).
Use `no_model()` for the import name, libraries, trampoline site and entry stack;
do not interpret a register left after the error as a returned value. Resetting
the executor discards bound import slots. Install the environment and bind
imports again before reusing the worker. The standalone PE64 example of this
sequence is an executable test in both embedding profiles.

**Produce embedding receipts (Windows x64, MSVC, Python 3).**
For the fail-fast commands and required pair verification, see the [embedding guide](EMBEDDING.md#diagnostics-and-acceptance).
From the repository root with the locked Cargo dependencies available offline:

```powershell
python rdex/tests/embedding_pack/run.py --features minimal > minimal-receipt.json
# Check $LASTEXITCODE before accepting the receipt. Repeat for the default feature set:
python rdex/tests/embedding_pack/run.py --features default > default-receipt.json
```

Each invocation builds the example and four integration binaries, then builds a
separate Cargo project in `examples/rdex-downstream`. Its only direct
dependency is the ordinary `rdex` library, not workspace test helpers. It has its
own lockfile. The runner checks the resolved library identity and features in both
builds and runs the programs under the host lock.

Exit zero and JSON `accepted: true` require the named success and failure cases,
the four example returns, and three actual compiler-built fixture DLLs (no silent
skip). The independent consumer checks the bits of a returned C `double` and
compares a Win64 variadic call against a compiled caller after executor reuse.
To run just that consumer against the two **repository-authored** DLLs named in
the receipt, from the repo root:

```powershell
cargo +stable run --locked --offline --target-dir target --manifest-path examples/rdex-downstream/Cargo.toml -- "<probe_fns.dll>" "<variadic_score.dll>"
```

Add `--features rdex-defaults` before `--` for the default library configuration.
The same downstream package also reads a synthetic 16-byte capture. To reproduce
just this check, no compiler-built DLL or real dump is needed:

```powershell
cargo +stable run --locked --offline --target-dir target --manifest-path examples/rdex-downstream/Cargo.toml --example snapshot_origins -- examples/rdex-downstream/fixtures/snapshot.txt
```

`OriginSet::IMAGE` returns the restored bytes over the declared edits, while
`CURRENT` refuses those bytes and still reads the unedited capture. A restore
straddling two edits is refused as `RestoreOutsideEdit`, even when their kinds
match. The public memory trait and permissions are available from `rdex::facts`;
there is no additional direct dependency for a client to declare.

For Win32, run the `win32_calls` example with the MSVC i386 `win32_scores.dll`
named in the receipt (use the same Cargo command, replacing the example name and
input path). The independent client checks two three-integer calls: cdecl leaves
argument cleanup to the caller; stdcall pops 12 bytes. Calling each with the
other convention is refused. Use `err.downcast_ref::<rdex::Win32StackMismatch>()`
to distinguish this from a guest execution or marshalling error. Its
`difference()` is **observed ESP minus expected ESP**, in bytes. This check is
not a certification of all Win32 calling conventions or return types.

**Capture text traces without redirecting process stdout.** On a
`FunctionExecutor`, use `replace_trace_output` to install an owned
`std::io::Write` destination and keep the old one. Routing and enabling are
separate: changing the writer leaves the counter and full-register mode intact.
Per-instruction lines and any call summary use the same destination.
`reset_for_reuse()` does not change the destination. Restore the writer even if
the guest call fails; explicitly flush a returned buffered writer to catch
errors the buffer's destructor cannot report:

```rust
let old = executor.replace_trace_output(Box::new(std::io::BufWriter::new(file)));
executor.enable_tracing(true);
let call = executor.execute_function(entry, vec![]);
let mut trace = executor.replace_trace_output(old);
let flushed = trace.flush();
call?;
flushed?;
```

A writer failure during tracing reaches the caller as a hook error, not a
successful guest return. The instruction counter includes the line that failed
to write. Replacing the failed sink does not rewind the guest or reset its
call stack. Colour follows the existing process-wide policy, even for files.

For failures from the bare `ExecutionController::execute_with_hooks`, use
`err.downcast_ref::<rdex::EmulatorError>()`. An `UnmappedMemory` reports
`address`, `size` in bytes, and `kind` (for example, `rdex::AccessKind::Read`);
an `UnsupportedInstruction` is a different variant. This needs neither a direct
dependency on `remu64` nor parsing the diagnostic. It does not describe errors
dispatched by the Windows environment. The standalone consumer tests both
failures and a successful instruction on a synthetic PE.

With an installed Windows environment, a guest access violation can instead
be an `rdex::winapi::UnhandledException`: inspect its exception record.
Inspect `Frame.establisher_read` before trusting the establisher value. A register
number means the walk read the volatile guest context, not a recovered frame.
The same field survives `Dispatch::Unhandled(record, frames)` and a typed error
downcast. Use `UnhandledException::reported_frames(&error)` for views of the
original marked walk even after adding error context. Direct dispatch and
plain-hook consumers can use `dispatch_exception_detailed` and
`take_unhandled_exception_detailed` to retain the full report.

For a heap refusal, `HeapRefusalReason::UnknownLayout.ntdll_size_of_image`
and `HeapRefusal::ntdll_size_of_image()` expose the same recorded module size:
an absent value is `None`, not zero. Older serialized reports without the field
still decode. Neither size nor timestamp alone selects a layout.

For an `EmulatorError::BudgetExhausted`, match `resource` against
`rdex::BudgetResource::{Instructions, WallTime, Calls, HostMemory}`. Its
`limit` and `spent` are in the units of that resource. The acceptance cases
keep the original typed error alive across a new call. For an opaque
`HostMemory` refusal, check `FunctionExecutor::requires_discard()`: a stack
reset is not recovery. Start a fresh executor from an intact CPU/memory
checkpoint (or reload the pristine image for a new call). Do not resume a
terminal worker. For the three other synthetic refusals, the same executor
can run a new call after resetting its stack.

`FunctionExecutor::new` starts without ceilings. Set all four with
`set_budget(rdex::Budget { .. })` while idle; `budget()` returns the policy
and `budget_spent()?` reports completed work, including unbounded epochs.
Raising or clearing the aggregate budget does not erase spent work. If a
replacement fails, the old limits and counters remain in force. Host bytes
are retained backing payload, not process RSS; wall time is cooperative and
excludes gaps between outer runs. For example, the following two tests check
enforcement independently of synthetic error forwarding:

```powershell
cargo +stable test --locked -p rdex --test nested_typed_cause_regression
cargo +stable test --locked --manifest-path examples/remu64-downstream/Cargo.toml --test aggregate_budget
```

The pack also builds a separate Rust client with only a normal dependency on
`remu64`. It pauses a four-byte `REP MOVSB`, hits an unmapped destination on
restart, then maps the page and completes the copy. The recorded remaining
counts are 3, 2 and 0. The attempted byte 33 never lands; the successful
retry writes 55. The parsed traces must match for owned and copy-on-write
memory. This is a cooperative core hook stop, not cancellation of a running
`rdex` call. To reproduce only this case:

```powershell
cargo +stable test --offline --locked --manifest-path examples/remu64-downstream/Cargo.toml --test rep_restart -- --nocapture
```

The same core client runs `forked_calls` in both profiles. It creates two
copy-on-write children at value 12 and changes the parent to 24. One child
returns after storing 6; the other stores 3 before a typed read error.
Resetting the first child's memory restores the backing value 1 and output
sentinel 0x55aa, not the fork point or its CPU state. The sibling and parent
retain their values. Both execution orders must appear in `core_fork_reset`.

Guest stack data for by-reference arguments and hidden aggregate returns is
written with its zero padding as one COW memory operation on both guest widths.
An unwritable tail leaves the prefix and stack pointer unchanged. Hidden return
storage is cleared in place; no equally sized temporary host buffer is required.
Size alignment and stack-pointer subtraction are checked before this write.
This is an atomic blob write, not a transaction for the entire call frame.

For repeated aggregate calls, keep a buffer of the declared return size and
pass it to `executor.read_return_struct_into(&mut buffer)?`. The slice length
is exact; do not round up to the stack alignment. No current aggregate or a
size mismatch leaves the buffer alone. If reading guest memory fails, discard
the buffer contents before reuse. The returned error retains its typed memory
cause. Use `read_return_struct()` when the result should own its bytes.
Schema 15 exercises both readback APIs in the ordinary client on x86 and x64.

The pack also requires the ordinary rdex-only `masked_simd` test program in both
profiles. It checks the actual refusal IP, MXCSR and retired count on both guest
widths, with and without Windows services. The unchecked control still returns
42. A nested shim cannot swallow the refusal; a failed Win64 variadic call
does not publish the previous hidden return buffer. Resetting the call stack
and restoring masked MXCSR allows the next valid call. The pair validator
requires the selected test artifact and its unfiltered process output, not
just a producer-supplied pass count. Receipts are local test evidence, not
signed build attestations.

The pack also executes functions from six small, repository-authored minidumps
through the ordinary `MinidumpLoader` and `FunctionExecutor` APIs. Distinct
32-bit and 64-bit files differ in their captured data byte (7 or 19) or lack
the second page of a two-page routine. The first call returns 42 or 54; its
write is visible in the executor overlay, not in the capture. The cross-page
routine returns zero if its RET is captured. If that page is missing, its XOR
retires, then the next fetch faults at `0x401000`, even though the region
metadata says executable. Attempting to execute captured non-executable data
is a different typed fault at `0x500000`, with zero retirements. Neither fault
is a successful return. A subsequent call works; a fresh executor sees the
pristine seed. No external dump, PE on disk, or zero-fill fallback is used.

```powershell
cargo +stable run --offline --locked --manifest-path examples/rdex-downstream/Cargo.toml --example capture_calls -- --emit target/verification/demo-captures
cargo +stable run --offline --locked --manifest-path examples/rdex-downstream/Cargo.toml --example capture_calls -- --check target/verification/demo-captures
```

Generation refuses to overwrite differing files, and the consumer accepts only
its known fixture bytes. The pack pins all six files before execution. This
is a local smoke matrix, not evidence for arbitrary dump dialects or VectRE.

The pack additionally verifies cancellation **during** guest execution. The
ordinary minimal and default builds do not expose `probe_function_with`.
The pack therefore builds a separate `guest_cancel` example with `rdex/oracle`
added to each original feature set; it checks the resolved features and pins
the distinct library, executable and two PE images. Run the optional row alone:

```powershell
cargo +stable run --offline --locked --manifest-path examples/rdex-downstream/Cargo.toml --example guest_cancel --features probe-oracle
```

The same bounded counter runs on x86 and x64. With a cap of 63 or 127 steps
the caller receives a step-limit report containing the guest write at step 4.
Allowing one more step with the same cancellation predicate yields
`Err(ProbeRefusal::Cancelled)`, not a partial report. The ordinary 512-step
allowance also gives that refusal. Reusing the environment then returns 107
in 306 steps and reproduces the plain, no-callback report; the source byte
remains 7. These are execution boundaries, not a host-time latency guarantee.

The pack also runs an additional example whose only library dependency is
`rdex`. Its authored PE has a read-only input image and a writable guest data
section. An instruction refusal at 1 leaves the executor usable. A failed
four-limit replacement keeps the old policy and spend; increasing the limit to
3, clearing it and running again yields cumulative counts 3, 3 and 5. A
separate executor warms the stack and then attempts the first guest data-page
write with its host-byte ceiling set to current usage. One instruction retires
before the actual allocation refusal. Resetting the stack cannot revive this
worker. A fresh executor reads the original 7 and can write and read back 42.
The receipt pins the example, its linked library and the exact PE bytes; the
pair checker verifies both executions rather than trusting a pass count. Run
this case alone with:

```powershell
cargo +stable run --offline --locked --manifest-path examples/rdex-downstream/Cargo.toml --example resource_budget
```

The receipt also requires downstream writer routing, restoration and error recovery, and includes the eight checked standalone memory-hook runs described below and records the commit, tracked worktree status, executable and
library identities, fixture and lockfile hashes, features and diagnostics. Before handing off a candidate, check both receipts together
against the full commit you intend to ship. Run this from the repository root:

```powershell
python rdex/tests/embedding_pack/pair.py --commit (git rev-parse HEAD) minimal-receipt.json default-receipt.json
```

Require exit zero and `accepted: true`. Receipts must match the running checker's schema; regenerate **both** profiles after an acceptance-schema change. Keep both original JSON files: the pair
result identifies their exact bytes. The checker reads the receipts offline;
it does not open their recorded paths or run any recorded command. It compares
the compiler, source and compiled fixture hashes, and checks named executed
tests and consumer results against their logs. Different profile-specific
library binaries are expected. Use receipts you trust: this checks consistency
and candidate identity, not a signature or a replacement for running the pack. The pack neither
changes VectRE nor enables a runtime mode that needs undoing. It does not certify
cancellation, arbitrary PE/dump handling, speed, or the full release gate.

**Floating-point scope.** With masked exceptions, SSE/VEX floating-point
`ROUND*`, `MIN*` and `MAX*` treat active subnormal inputs as signed zero when
`MXCSR.DAZ` is set. For MIN/MAX this happens before comparing the two operands:
a tie selects the second operand, including its zero sign. Scalar `COMIS*` and
`UCOMIS*` (including VEX) also apply DAZ before setting the integer flags:
a negative subnormal compares equal to zero without raising DE. SSE/VEX scalar
and packed `CMP*` predicates apply DAZ to each compared lane before producing
its mask and exception flags; scalar merge lanes are not compared. SSE/VEX
`SQRT*` applies DAZ before computing the result and flags: the square root of
a negative subnormal is then negative zero, without a new invalid-operation
flag. Scalar, packed, horizontal and alternating floating-point ADD/SUB
apply DAZ to both inputs, not the output: with FTZ clear, subtracting adjacent
normal numbers can still return a subnormal result. Scalar and packed SSE/VEX
MUL/DIV also apply DAZ before classifying exceptions: a finite normal
numerator divided by a subnormal denominator then raises divide-by-zero,
whereas two subnormal operands divided by one another raise invalid operation.
Scalar and packed conversions between `f32` and `f64` apply DAZ in the
source precision: widening a negative subnormal then yields negative zero;
with FTZ clear, narrowing a normal double can still yield a subnormal single.
With FTZ set and underflow masked, a tiny conversion result is flushed to
signed zero with UE and PE. Widening does not flush a normal result.
For scalar conversions to signed 32/64-bit GPRs and packed conversions to
signed doublewords, DAZ makes a subnormal input an exact integer zero, with
no new precision flag. This also holds for the truncating forms that ignore RC.
VEX FMA3 applies DAZ separately to both multiplicands and the addend before
the fused calculation. A subnormal multiplicand with an infinite partner can
therefore produce invalid operation; scalar merge lanes are not operands.
For SSE/VEX floating ADD/SUB (including horizontal and alternating forms)
and MUL/DIV, as well as VEX FMA, FTZ with underflow masked flushes a tiny
result to a zero of the same sign and sets UE and PE, even when the unflushed
subnormal was exact. An exact zero does not itself raise these flags. Each
packed lane is handled independently. For FMA only the final fused result is
flushed, never the intermediate product. Pre-existing sticky flags are retained.
SSE/VEX dot products apply guest rounding, DAZ and masked FTZ to each
selected multiply and each add in the horizontal sum. Masking an input
skips its multiply; masking the output alone does not suppress sticky flags.
The choice between simultaneous horizontal NaN payloads is not portable.
This is not general FTZ/DAZ or unmasked exception support.

**Repeated calls on one engine.** `Engine::with_saved_cpu_context` is useful
when a probe should return a value or an error without leaving its guest
registers behind. For example, with an initialized `engine` and guest range:

```rust
let result = engine.with_saved_cpu_context(|e| {
    e.emu_start(begin, end, 0, instruction_limit)?;
    Ok::<_, remu64::EmulatorError>(e.ymm_read(remu64::Register::YMM0))
});
```

Read the result *inside* the closure. On exit (including an early `?` or
unwinding), the entry RIP, full vector registers, guest MXCSR and other CPU
fields are restored. A store that completed before a later error remains in
memory. To reuse a clean memory image, reset an appropriate CoW overlay
separately; this discards **all** its changes, not just this call's stores.
For a deliberately checkpointed or resumable run, keep using the explicit
`context_save` / `context_restore` pair instead. Save after a completed instruction and
resume at the saved RIP. A separately initialized engine needs its own code
and memory mappings: the CPU context includes the live x87 stack, tags and
control word, not the pointed-to bytes. The offline ZIP contains a test that
resumes after `FSINCOS` and checks the exact bytes of a ten-byte store spanning
two mapped pages. Run it from `host/`, where Cargo and installed subcommands discover the bundled
registry configuration. Using only `--manifest-path` from another directory does
not select that configuration:

```text
cargo +stable test --locked --offline --test x87_context
```

**CRC-32C checksum (offline kit).** From `host/`, run
`cargo +stable test --locked --offline --test crc32c`. Set
`REMU64_REQUIRE_SSE42=1` to require hardware agreement rather than allowing
the portable reference alone. A native Win32 process checks an eight-byte
operand with two SSE4.2 dword updates, low-address dword first. Win64 uses a
single qword update. The two modes do not claim the same host encoding.

**Packed text comparisons (offline kit).** On an SSE4.2 Windows x86 or x64
host, run `cargo +stable test --locked --offline --test packed_text` from
`host/`. Set `REMU64_REQUIRE_SSE42=1` to reject a missing hardware oracle.
Both host widths exercise a Mode64 guest: index and mask forms, explicit and
zero-terminated lengths, and signed versus unsigned byte and word ranges.
This is a correctness test, not a throughput measurement.

**Compiler-generated C ABI calls (offline kit).** From `host/`, run
`cargo +stable test --locked --offline --test compiled_mix_slices`.
The Rust array fixture calls separate Win32 cdecl and Win64 code bodies. One
schedule pauses after a partial output store and moves the CPU context **and**
the guest memory to a fresh engine. The test checks the return, stack, preserved
registers, output words and surrounding bytes; it is not a speed measurement.
The source and compiler provenance are in `remu64/tests/common/rust_fold/`.

**Forking both CPU and memory.** If independent numerical calls need the
parent's *current* registers and dirty pages, clone the configured
`Engine<CowMemory<Arc<OwnedMemory>>>` for each call. Build and populate
the base before sharing it through `Arc`; perform later writes through
`engine.memory` (the CoW layer), not the shared base. A completed store
before a later guest error is still visible in that child, not in its parent
or sibling. In this example the failing non-REP load leaves the child RIP on
the load, not at the data address reported in the error. Drop the child to
discard the whole call. Do not use
`reset_to_base()` to return to a fork point: it also drops changes inherited
from the parent's overlay and leaves the child's CPU untouched. This recipe
does not isolate side effects of external hooks or a concurrently changing
custom backing.

Independent public-API acceptance command (no VectRE checkout or native
C/C++ compiler required by the fixture):
`cargo test --offline --locked --manifest-path examples/remu64-downstream/Cargo.toml --test forked_calls`.
The same fixture runs in the normal `sse_test` suite.

**Running with a checked SIMD profile from a separate Cargo project.** The
downstream package uses `remu64` as a normal path dependency with its own
lockfile. To see the three outcomes a caller must distinguish, run:

```powershell
cargo +stable run --offline --locked --manifest-path examples/remu64-downstream/Cargo.toml --example checked_run
cargo +stable test --offline --locked --manifest-path examples/remu64-downstream/Cargo.toml --test mxcsr_profile
```

For an ordinary `rdex` caller, `FunctionExecutor::set_require_masked_simd(true)`
selects the same admission rule for subsequent function calls (default: off).
Match `error.downcast_ref::<rdex::MaskedSimdRunError>()` for `Unmasked { rip,
mxcsr }`; ordinary failures retain their own types. Same-engine nested starts
and raw resumes share the check, even when a shim catches the child error and
restores the CPU. A refusal does not roll back prior guest instructions, undo
host effects, or deliver an architectural SIMD exception. Repair the guest
controls and prepare a new call, or explicitly opt back into legacy behavior.
The guard does not constrain independently constructed or cloned engines.

The example reports a completed addition (`eax=42`), refuses the same addition
after an unmasking `LDMXCSR` (`rip=0x1003`, unchanged `eax=41`), then reports
an unmapped instruction fetch at `0x2000` as an engine failure, not a profile
refusal. It never masks the guest's controls to obtain an answer. The tests
reuse the workspace's guest-state fixtures without its dev dependencies.
The core crate declares no Cargo features: enabling or disabling dependency
defaults currently resolves the same core feature set. This is distinct from
the minimal and default **rdex** profiles in the embedding pack.

**Pre-timing peer coverage.** Four historical Unicorn 2.1.4 scalar rows
include raw RFLAGS; the state check now also compares IF and DF without
treating IMUL's undefined arithmetic flags as portable. Those captures do
**not** contain XMM or MXCSR. Eight additional MULSD/DIVSD rows check full
legacy destination and source preservation, sticky flags and rounding in
remu64; on x86-64, native SSE2 independently checks both XMM registers and
MXCSR. These eight rows have **no measured Unicorn result** and are not
eligible for a matching-work speed comparison. Run the standalone fixture
without VectRE or timing:
`cargo test --offline --locked --manifest-path examples/remu64-downstream/Cargo.toml --test peer_state -- --nocapture`.

**Native x64 caller's floating-point environment (MSVC).** Guest MXCSR is
`engine.cpu.mxcsr`; it is not the MXCSR of the calling thread. Do not load
a guest MXCSR into the host thread. Rust expects the default host rounding,
exception masks and subnormal controls on entry; ordinary host floating-point
arithmetic can also set the caller's sticky exception flags. Do not read those
as guest status. See [Rust's MXCSR contract](https://doc.rust-lang.org/core/arch/x86_64/fn._mm_setcsr.html).

If a native caller uses a different SSE environment or needs its exception
flags preserved, enter [this C++ scope](../examples/native-mxcsr/include/remu64_mxcsr.hpp)
**on the native side before calling Rust**, on every thread that enters:

```cpp
#include "remu64_mxcsr.hpp"

{
    remu64_native::mxcsr_scope rust_fp;
    call_my_rust_entry(); // your own ABI adapter, not a symbol exported by remu64
} // the original thread MXCSR, including its sticky flags, is restored
```

Compile the native boundary with `/fp:strict`. The scope installs `0x1f80`,
supports nesting, and restores on return, error return or ordinary C++
unwinding. It covers SSE MXCSR only: not the x87 control word, other threads,
nonlocal jumps, process termination, or unwinding across Rust FFI. Native
callbacks made *during* the call see the normalized controls unless they
establish and restore their own environment before returning to Rust.
No wrapper is installed automatically in the Rust API.

The [standalone Win64 consumer](../examples/native-mxcsr) runs actual guest
`DIVSD` with two guest rounding modes, including an emulator error return.
Reproduce from the repository root (MSVC x64, no VectRE checkout required):
`cargo run --offline --locked --manifest-path examples/native-mxcsr/Cargo.toml`.

The companion test runs the scalar and FMA guest matrices with each caller
rounding direction and each DAZ/FTZ combination supported by this processor.
It checks the complete set of caller profiles and restores the caller's
sticky flags. Only the C++ boundary uses non-default controls; the Rust
guest code always runs with default host controls. From the repository root:
`cargo test --release --offline --locked --manifest-path examples/native-mxcsr/Cargo.toml --test normalized_caller --test normalized_fma`.

**Win64 ellipsis arguments.** Use `execute_win64_variadic_function(va, named, tail, return_kind)`
for a known variadic prototype. For example, for `score(float head, int tag, ...)`
pass `[Float32(1.25), Integer(3)]` as named arguments and
`[Float32(2.5), Float(-3.5), Float32(4.25)]` as the tail (both lists are vectors).
Unlike `execute_function_with_return`, this duplicates floating register arguments
in the corresponding integer registers; only tail floats widen to double. Do not
add the hidden return pointer yourself. This does not infer unknown signatures
or select a Win32 ABI. See the [Microsoft x64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention#varargs).

**Win64 scalar result registers.** `get_return_value()` reads raw RAX, not
a result selected from a signature. After checking a call's outcome, use
`let regs = exec.win64_scalar_registers()?;` for a snapshot. Read `regs.rax`
for an integer/pointer and `regs.xmm0_f32()` or `regs.xmm0_f64()` for a
declared C `float` or `double`. This works with fixed and variadic calls;
the register view does not prove that the call returned or that an output
is valid after an error. For x86 use `Win32CallOutcome`, not this view.

The CLI defaults to the raw integer register. For a known Win64 floating
result, for example, run `rdex --return-format f64 sample.dmp 0x140001000`.
Floating modes print the decimal value and its exact bits; they do not change
argument types. See the [Microsoft x64 return-value convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention#return-values).

**Read-back after a failed call.** Check the execution result first. Once a
new frame starts marshalling, a failure in setup, guest execution or the Win32
stack-discipline check leaves no aggregate return slot and no output strings.
Guest registers and memory remain available for diagnosis; bytes written by
the failed call are not committed return values. A refusal before frame setup
(for example, using the Win32 entry on a Win64 process) does not replace the
previous completed frame.

- Architecture follows the dump: a 32-bit dump runs in `EngineMode::Mode32`
  (WOW64 dumps: `load_native_view_of_wow64` / `wow64_view()` if you need the 64-bit side).
- `ExecutionController::execute_with_hooks_outcome(..)` (formerly `execute_with_hooks`, now deprecated) is the entry when you need your
  own `HookManager` (trace, breakpoints, API interception). **Which entry
  dispatches what:** `FunctionExecutor` (through `execute_guest_with_outcome`) owns the run and
  dispatches everything below; on `execute_with_hooks` with rdex's `ExecutionHooks`
  inside yours, an `int3` or a `RaiseException` is dispatched from inside the hook
  (a handler that continues continues the run; one nothing handles is the run's
  error naming it, with the typed record readable once from
  `WindowsEnvironment::take_unhandled_exception`; an `__except` that would unwind
  is refused by name, because only a run rdex owns can restart the engine at the
  landing), while a hardware fault stays the engine's error as it always was.
  Use `execute_guest_with_outcome` for the whole dispatch.
- **A fault is delivered to the guest's handlers first (wave 5, task 3).** With
  the environment installed, an `Err` the engine raises at a guest RIP — an access
  violation, `ud2`, `cli`, a divide by zero, `int3`, and `RaiseException` — becomes
  the `EXCEPTION_RECORD` Windows builds for the same instruction (every field
  measured against the host's own record) and goes through
  `rdex::winapi::exceptions`: the vectored handlers (`AddVectoredExceptionHandler`,
  `First` honoured), then each frame's language handler through the unwinder
  (`__C_specific_handler` is rdex's shim over the `SCOPE_TABLE_AMD64`: filters,
  `__except` landing pads with `Rax = code`, `__finally` on the unwind pass), then
  the `SetUnhandledExceptionFilter` filter. Every handler runs as a nested
  emulation on the same engine under the same hooks (16 deep at most; a handler
  that faults is dispatched again, and one that is not handled is reported naming
  both records and the depth). `Continued` and `Unwound` keep the run going; an
  exception nothing handles is the run's `Err`, now a typed
  `rdex::winapi::UnhandledException` (`error.downcast_ref::<UnhandledException>()`)
  carrying the record and the frames walked. A frame handler continuing an
  `EXCEPTION_NONCONTINUABLE` exception gets `STATUS_NONCONTINUABLE_EXCEPTION` (a
  vectored handler's continue is obeyed — both measured). A handler that
  continues **every** record, `STATUS_NONCONTINUABLE_EXCEPTION` included, is
  refused by name after `rdex::limits::MAX_DISPATCH_NESTING` (34) nested
  dispatches (wave 6 task H1): the re-dispatch reuses the first context, so it
  grew only the host's stack and ended in an uncatchable `0xC00000FD`; Windows
  would grow the guest's stack instead (not measured). The oracle is Windows
  dispatching the same hand-assembled bytes (`rdex/tests/seh_host_oracle.rs`). **A
  32-bit guest (`Mode32`, a PE32 or a 32-bit dump) dispatches too** (wave 5 task 6):
  the same entry walks the `FS:[0]` chain — `EXCEPTION_REGISTRATION_RECORD`s,
  each handler called `__cdecl` with the x86 `EXCEPTION_RECORD`/`CONTEXT`
  (`rdex::winapi::context`'s 716-byte layout), `_except_handler3/4` being the
  guest's own CRT code — and `RtlUnwind` is a shim doing the unwind pass the way
  the x86 host does (`TargetIp` ignored; the caller continues with `eax =
  ReturnValue` and `FS:[0]` at the target, and transfers to its `__except` block
  itself). Measured against a real WoW64 child running the same handlers
  (`rdex/tests/seh32_host_oracle.rs`): `RaiseException`'s flags are `0` on x86 (no
  `EXCEPTION_SOFTWARE_ORIGINATE`), the context flags are `0x1007f` for hardware and
  raised exceptions alike, `int3` is on-the-instruction as on x64, and the second
  record a frame handler's continue of a noncontinuable exception gets carries flags
  `0x1`. A record may lie on the layout's stack band (where every run pushes) or in
  the TEB's `StackLimit..StackBase` (a dumped thread's, where its chain head points)
  — the dump cell of `win32_join_oracle.rs` runs a `__try`-shaped callee out of a
  32-bit dump. Refused by name: a record outside both ranges or misaligned (on the
  host, inferred from ntdll: `EXCEPTION_STACK_INVALID` and a second-chance fault on
  the dispatch pass, `STATUS_BAD_STACK` from `RtlUnwind`; measured only that the
  handler is never called and the process dies with the fault's code), a
  chain that cycles or exceeds 4096 records, nested/collided dispositions, an exit
  unwind, and a 64-bit guest's `RtlUnwind` (use `RtlUnwindEx`). The x86
  `RtlCaptureContext`/`RtlRestoreContext` shims still refuse a 32-bit caller. A
  stray `int3` in guest code is `STATUS_BREAKPOINT` to the guest now;
  `WindowsEnvironment::keep_int3_as_no_op(true)` restores the old step-over for a
  dump littered with a debugger's breakpoints.
- `rdex::winapi::exceptions::record_for_fault` is the engine-error → record
  mapping if you translate faults yourself; `WindowsEnvironment::dispatch_exception`
  is the dispatcher; `WindowsEnvironment::call_guest` calls a guest function from
  host code with a slice of integer arguments (the four registers on x64, pushed
  right to left on x86 — the slice replaced a `[u64; 4]` in task 6; VectRE does
  not call it, grep 2026-09-18) and returns `Rax`/`Eax`.
- What a shim does not implement is a **loud** `HookError`/`UnsupportedInstruction`,
  never a silent zero. Treat every `Err` as a finding to display, not a bug to hide.

### 1.4 PE files without a process (`rdex::pe_*`)

- `PeImage::load(bytes)` / `load_at(bytes, base)`; `.sections()`, `.relocations()`,
  `.tls_directory()`, `.data_directory(i)`, `.map_into(&mut memory)`.
- `read_pe_imports(&image)`, `read_pe_delay_imports(&image)` (both thunk widths;
  bound imports ignored like Windows does), `read_pe_exports(&image)` (forwarders
  are `PeExportTarget::Forward`; an export above the directory is an address —
  a bug here was fixed on 2026-09-17).
- **New:** `read_pe_exception_directory(&image) -> Vec<PeRuntimeFunction { begin, end, unwind_info }>`
  and `lookup_runtime_function(&table, rva)` — the x64 `.pdata` table, compared
  byte-for-byte with the host's `RtlLookupFunctionTable` on 15,543 entries.
  Use it for "is this RVA inside a function / where does the function start"
  on x64 images. The guest-visible `RtlLookupFunctionEntry` shim exists since
  wave 4 (`.pdata` first, then the dump's dynamic tables; 32-bit callers get an
  `X64Only` refusal). **The unwinder and the dispatcher exist since wave 5
  (T1–T3) — do not write your own:** `rdex::unwind::virtual_unwind(memory,
  image_base, control_pc, &entry, &context, HandlerType) -> Unwound { context,
  establisher_frame, handler, language_data, restored_from }` is
  `RtlVirtualUnwind` over a memory view (compared frame for frame with the
  host's on 6,417 shipped functions), a stack walk is that in a loop with
  `lookup_runtime_function` (a pc in no entry is a leaf: `[Rsp]` is the return
  address), and the exception dispatcher is §1.3's. The guest-visible shims —
  `RtlVirtualUnwind`, `RtlUnwindEx` (unwind handlers called), `RtlCaptureContext`,
  `RtlRestoreContext` — are registered by default.
- **New in wave 4 (every one compared with the host's own reader):**
  `read_pe_load_config(&image) -> Option<PeLoadConfig>` (at the image's width,
  as far as its own `Size` goes and never past the image; `PeProcess`
  initialises the `/GS` `SecurityCookie` the way `LdrpInitSecurityCookie` does
  and reports it in `security_cookie()`); `read_pe_certificates(file_bytes)
  -> Vec<PeCertificate { offset, length, revision, kind }>` (the attribute
  certificate table's headers — a file offset, mapped by nobody; an
  unaligned table or a `dwLength` below 8 is refused by name because
  `imagehlp` answers those "unsigned and signed at once"; **no Authenticode
  verification**, by design); `read_pe_resources(&image) -> Vec<PeResource>`
  + `lookup_resource(..)` (the three-level tree; the shims answer from it with
  the host's language-fallback order — thread **UI** language first).
- **An image's language from its resources (your R40; task R40, 2026-10-20,
  facts version 26, published):** `rdex::facts::resource_facts(&image)
  -> Result<ResourceFacts, PeResourceError>`.
  - `ResourceFacts { leaves, languages, version }`: `languages` is every
    `LANGID` at the tree's third level, ascending, each a `LanguageCount
    { language, leaves, types }` with its leaves per type (`TypeCount { kind:
    ResourceId, leaves }`: integer types ascending, then string types by
    name). `LANG_NEUTRAL` (0) is listed like any other language. rdex does
    not map a language to a code page: that stays yours.
  - `version: VersionInfoState` is one of three, never two at once:
    `Absent` (no `RT_VERSION` leaf named 1 — an answer), `Read(VersionInfo
    { language, data_rva, size, translations })`, or `Refused(PeResourceError)`
    (the leaf is there and is no readable `VS_VERSIONINFO`). The leaf is the
    file's own `RT_VERSION`/1 that `FindResourceW` picks for a neutral
    request on the emulated `en-US` thread (neutral, then `en-US`, then
    English, then the first listed; the oracle holds the pick to the host's
    `FindResourceW`) — **not** what `GetFileVersionInfoW` answers on a
    MUI-split image (see the last bullet). `translations` is `NoVarFileInfo`, `NoTranslation`, or `Listed
    { pairs }` — each `Translation { language, code_page }`, in the block's
    order, possibly several, empty for a zero-length value — by the path
    `VerQueryValueW(L"\\VarFileInfo\\Translation")` takes (the first
    `VarFileInfo`, its first `Translation`; keys without regard to ASCII
    case; a value's extent `wValueLength` units of two bytes when `wType` is
    not 0, and the `Translation` read as `wValueLength` bytes whatever its
    `wType`, as Wine's and ReactOS's `VerQueryValueW` do).
  - **Where the parse is stricter than the host, by design** (fix round 1,
    review M2/M3): each of these is a refusal here where `VerQueryValueW` is
    lenient — a `Translation` that is not whole four-byte pairs (`PE0303`;
    the host hands out the bytes and its callers read `len / 4` pairs), a
    root key other than `VS_VERSION_INFO` (`PE0302`), trailing padding of
    six or more zero bytes after the last child (`PE0301`; the host stops
    at the `wLength` of 0 and answers "not found"), and a malformed sibling
    before `VarFileInfo` (`PE0301`). Read none of them as "the host would
    fail too". The oracle counts the blocks rdex refuses where the host's
    parser reads a `Translation` (0 on this host).
  - **One rule for both doors** (fix round 1, review I1): the languages
    and their counts come from the directory's structure alone — no leaf's
    data is read for them — so `resource_facts(&image)` is exactly
    `resource_facts_from` over the image and both answer the same on the
    same bytes. A malformed structure refuses the whole answer; the only
    leaf data read is the version leaf's, whose failure is
    `VersionInfoState::Refused` beside the languages. A leaf whose data runs
    past the image (`PE0297`) refuses `read_pe_resources` — whose callers
    slice the image with every leaf — and not the facts.
  - A refused **tree** is the `Err` (`PE0290`..`PE0296`, `PE0298`,
    `PE0299` and `PE0304`: past the address space, an entry past the
    directory, a loop or a directory shared by two parents, a fourth level,
    a data entry above the language level, a 32-bit id, a named language,
    unreadable bytes — a directory slot past the image among them — a walk
    ceiling, two directory tables that overlap). A refused **version
    block** (`PE0298`, `PE0300`..`PE0303`: unreadable, truncated, a
    `wLength`/`wValueLength` that lies, a wrong or unterminated key, a
    `Translation` that is not whole four-byte pairs) is
    `VersionInfoState::Refused` beside the languages. `PeResourceError::code()`
    and `to_refusal()` give the code and a `Refusal`. The walk is capped at
    `MAX_RESOURCE_ENTRIES` (1,048,576) entries and `MAX_RESOURCE_NAME_UNITS`
    (1,048,576) units of names handed out; the most on this host's System32
    and SysWOW64 are 3,234 leaves and 24,610 units.
  - `resource_facts_from(directory_rva, directory_size, &mut read)` is the
    same answer over any bytes, through a closure handed an RVA and a buffer
    to fill — for a module `PeImage::load` refuses (a managed image is
    refused there, `PE0006`; its resources are read through this door).
  - **The existing resource doors changed too** (fix round 1, review M5 and
    M6). They share the one walker, so its new refusals reach every door
    over it: an overlapping directory table (`PE0304`), a directory shared
    by two parents (`PE0292`), and the two walk ceilings (`PE0299`). Those
    doors are `read_pe_resources`, and so `embedded_images` and the
    `string_tables*` / `string_table*` inputs; `lookup_resource` and
    `find_resource` over the walked list; and the guest `FindResource*` /
    `LoadResource` shims, which now fail the call on such a tree. No image
    of this host's System32 or SysWOW64 meets any of these (0 disagreements
    over 6,119 images; the maxima are far under the caps). Every refusal
    keeps its pre-R40 sentence **except `PE0298`**: a read the byte source
    refuses is wrapped as "the resource bytes at RVA … (N bytes) could not
    be read: <the source's sentence>", and the source's own error type no
    longer downcasts out of `walk_resource_directory`'s error (no in-tree
    caller relied on it: the shims keep the guest fault apart).
  - Measured on 2026-10-20 against the host on every image of System32
    (3,765) and SysWOW64 (2,354): the `(type, name, language)` triples of
    `EnumResourceLanguagesExW` on all of them, and the Translation pairs of
    `VerQueryValueW` over the same block bytes on all 6,059 with a version
    block; 0 disagreements, 0 left out. Two loader facts you may meet:
    an inbox image with a `%SystemRoot%/SystemResources/<name>.mun` is
    enumerated by the loader as that `.mun` (240 images: the file's own
    tree is not what the loader serves), and `GetFileVersionInfoW` on a
    MUI-split image reads the language companion's block (5,540 of 6,059),
    whose `Translation` names the companion's language, not the file's.
    The oracle now asks `GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, ..)`,
    holds the version leaf rdex picks to the host's `FindResourceW`, and
    keeps the host's other answers in named, capped buckets (fix round 1,
    review I2): the pick agreed on all 6,059; `FILE_VER_GET_NEUTRAL` read
    the file's own block on 621 and a block the file does not hold on 5,438
    (the flag still takes the strings' block from the MUI companion), never
    none and never another leaf.
- **Block A of your request list (wave 5 T7, 2026-09-18 — delete your copies;
  `docs/VECTRE-REQUESTS-STATUS.md` is the ledger for all 29 items):**
  - item 1: `read_pe_exports_from_memory(&dyn MemoryTrait, base) -> Vec<PeExport>` —
    the same `PeExport`s as `read_pe_exports`, entry for entry (pinned on the four
    symbolizer DLLs, every named local against `GetProcAddress`); replaces
    `vect-image/src/exports.rs`. Ceilings named: `NumberOfFunctions`/`NumberOfNames`
    ≤ 1,000,000 (`MAX_EXPORT_ENTRIES`; a table whose last ordinal leaves `u16` is
    refused first), a name ≤ 4096 bytes (`MAX_EXPORT_NAME_LENGTH`). An empty
    directory is `Ok(vec![])`; anything malformed is an `Err` naming the number.
  - item 2: `mapped_headers(memory, base) -> MappedHeaders { is_64_bit, entry_rva,
    size_of_image, number_of_directories, optional_header_rva, section_count,
    characteristics }` and `mapped_data_directory(memory, base, index) ->
    Option<(rva, size)>` (`None` past `NumberOfRvaAndSizes` or for a `(0, 0)`
    slot; a half-zero slot is returned as it is — filter as you need); replaces
    `vect-image/src/minidump.rs::mapped_headers`. This is now the **one** PE header
    walk over guest memory in rdex — `mapped_exception_directory`, the
    `FindResource` shims and `PeSymbolizer` all go through it. Refuses by name: no
    `MZ`, no `PE\0\0`, a magic that is neither `0x10b`/`0x20b`, `SizeOfImage` above
    1 GiB, headers past the module's own `SizeOfHeaders`, and a `SizeOfHeaders`
    past `SizeOfImage`; `number_of_directories` is capped at 16 (the loader's
    answer, whatever the header declares). A synthetic module you build yourself
    must therefore set `SizeOfHeaders` — a zero is refused. Compared with
    `ImageNtHeader` / `ImageDirectoryEntryToDataEx` for every index 0..16.
  - item 6: `read_pe_debug_directory(&image)` / `read_pe_debug_directory_from_memory(memory, base)
    -> Vec<DebugEntry { kind, rva, file_offset, size, time_date_stamp, payload }>` —
    **every** entry, payload decoded by type: `DebugPayload::CodeView(PdbInfo {
    guid, age, filename })` (RSDS — match your sidecar PDB by GUID **and** age),
    `Pogo(Vec<(rva, size, name)>)`, `Repro(hash)`, `VcFeature([u32; 5])`,
    `ExDllCharacteristics(u32)`, `Other(bytes)`. `DebugPayload` is `#[non_exhaustive]`
    (match with a wildcard arm — wave 6 adds `NotRead { size, reason }`). Ceilings:
    64 entries, 64 KiB per payload, both named. `PeSymbolizer::get_pdb_info` answers from this reader
    (its private RSDS copy is gone); compared entry for entry with
    `ImageDirectoryEntryToDataEx(IMAGE_DIRECTORY_ENTRY_DEBUG)` and the RSDS key with
    dbghelp's `SymGetModuleInfoW64`.
  - item 11: `chain_parent(&table, memory, base, index) -> Option<usize>` — the
    index in `table` of the **primary** a `UNW_FLAG_CHAININFO` fragment belongs to,
    following the chain to its end (32 deep is a loop, refused by name); `None` for
    a primary. On the four `.pdata` sample DLLs: 3,020 fragments, and `wintrust.dll`
    has two-deep chains, so one hop is the wrong answer. Count a fragment as a
    chunk of its parent, not a function. The host's `RtlLookupFunctionEntry` on a
    fragment's `begin` answers the fragment — the chain is data, not lookup.
  - item 5: `ModuleHit` (§1.1).
- **Loader parity (wave 5 T8, 2026-09-18 — your `Engine.dll` finding, closed):**
  for every PE structure rdex reads, **the rule is the Windows loader's**
  (`ntdll`'s `LdrRelocateImageWithBias` / `LdrProcessRelocationBlockLongLong` /
  `LdrpGetProcedureAddress`), measured on the host — not `object`'s and not the
  specification's. `object` keeps only the container (DOS/NT headers, section
  table). Two rules it had and the loader does not were the two refusals you
  hit: relocation blocks are now read as `(SizeOfBlock - 8) / 2` entries with
  no alignment required (`Engine.dll`'s `0xa` / `0x12` blocks), and the export
  tables are read **by RVA from anywhere in the image** (its tables sit 2 MB
  below the directory, `Name == 0`). Measured: `LoadLibraryExW` relocates
  `Engine.dll` to `0x6ba50000`, `GetProcAddress` answers 13,780 / 13,780
  ordinals and `?$TSS0@?1??eventReset@UCanvas@@QAEXXZ@4HA` → RVA `0x2366bf4`;
  `read_pe_exports` now gives the same list, and so do `Core.dll`, `NWindow.dll`,
  `bb.dll`, `msxml4a/r.dll` and `aegisty.bin` from the same directory.
  - **Every leniency is named, never silent:** `PeImage::load_notes() ->
    &[LoadNote]` and `read_pe_exports_with_notes(&image)` /
    `read_pe_exports_from_memory_with_notes(memory, base) -> (Vec<PeExport>,
    Vec<LoadNote>)`. `LoadNote` is `#[non_exhaustive]` with a stable code per
    variant (`note.code()` → `"PE1001"`..; `Display` is one line naming the
    numbers): `PE1001` unaligned relocation block, `PE1003` relocations not
    walked (the image sits at its preferred base — the loader does not read the
    table there and neither does rdex, so a malformed table is found on the first
    rebase, as on Windows), `PE1004` export table outside the directory, `PE1005`
    `Name == 0`, `PE1006` an export entry at or past `SizeOfImage` (listed under
    its ordinal; `GetProcAddress` answers `base + rva` for it, measured — no
    bounds check), `PE1007` a name pointer past the image (the slot keeps its
    ordinal, loses its name; the host **faults** inside `GetProcAddress` on it),
    `PE1008` name table not sorted (the host's binary search misses names —
    measured: `Zeta, Alpha, Mid` answers `Alpha` and `Mid`, `Zeta` is
    `ERROR_PROC_NOT_FOUND`), `PE1009` `HIGHADJ` applied (consumes the next entry,
    `ntdll`'s `+0x8000` rounding), `PE1010` an ordinal-table index past
    `NumberOfFunctions` (name dropped; host `NULL`), `PE1011` a section's
    `SizeOfRawData` short of a 512-byte sector, mapped to the sector's end as the
    host maps it (`bb.dll`), `PE1012` an `AddressOfFunctions` of 0 with a
    non-zero `NumberOfFunctions` (the table is read at RVA 0, over the DOS
    header, as the loader reads it — measured: ordinal 1 answers
    `base + 0x5a4d`), `PE1013` a name with no NUL before `SizeOfImage` (name
    dropped; the host faults on it, as for `PE1007`). `PE1002` is reserved and never emitted: a zero
    `SizeOfBlock` is **refused** because the loader refuses it (measured at both
    widths). `HIGH`, `LOW` and `HIGHADJ` relocations are applied now
    (`RelocationKind` gained the three; match with a wildcard); `HIGHADJ`'s
    addend is **zero-extended**, as the host does it (measured on an addend of
    `0xf000` — the WRK source sign-extends, and the host overruled it). Wave 6 T1 folds
    `LoadNote` into `Diagnostics`; the codes survive that fold.
  - Two more things the loader does that rdex now does too, found by the byte
    comparison: the mapped header's `PointerToRawData` is **zeroed** for a
    section whose `SizeOfRawData` is 0 (the four protected DLLs above), and a
    short `SizeOfRawData` is copied to the end of its sector (`PE1011`) — only
    the declared bytes have to be in the file; a sector cut off by the file's
    end is zero from there, as the host maps it (measured).
  - **What is still refused** (a loader leniency outside this task, ledger item
    3): an image with no relocation directory, or `RELOCS_STRIPPED`, that you
    ask to load away from its preferred base — the loader maps such a file
    anyway, unrelocated (21 resource-only `System32` DLLs and `L2.exe` on this
    host); `PeImage::load_at` refuses to map it wrong. Load it at the preferred
    base; the export RVAs are the same either way.
  - The instrument: `rdex/tests/loader_parity_oracle.rs` (`RDEX_REQUIRE_LOADER_PARITY_ORACLE=1`)
    compares `PeImage::load_at` and both export readers with
    `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)` + `GetProcAddress` by ordinal
    and by name over every DLL the host loads from `System32` (in-process) and
    `SysWOW64` (through an i686 child), and over **every file under each
    `;`-separated directory in `RDEX_PE_CORPUS`** — set it to your game's
    directory and a file the host loads that rdex refuses is a red test naming
    the file. Fifteen leniency fixtures are measured on the host at both widths
    and their verdicts pinned; `pe_image_host_oracle.rs` compares the same corpus
    byte for byte with the host's mapping (1,006 files on 2026-09-18);
    `pe_parsers_never_panic.rs` drives both parsers with `proptest`.
- **Typed refusals, lenient loading, one diagnostics model (wave 6 T1,
  2026-09-19 — your items 3, 4, 28; the ledger has the full rows):**
  - `PeImage::load_lenient(file) -> Result<(PeImage, Diagnostics), PeLoadError>`
    and `PeImage::load_with(file, LoadOptions)`; `load` / `load_at` are
    unchanged and are `load_with(LoadOptions::strict()[.base(b)])` with the
    error converted to `anyhow` (`downcast_ref::<PeLoadError>()` gets it
    back). `LoadOptions::{strict, lenient}` plus `.base(u64)`,
    `.relocate(bool)`, `.directories(DirectoryPolicy)`,
    `.truncated_file(TruncatedFilePolicy)`,
    `.dynamic_relocs(DynamicRelocsPolicy)`; `Default` is `strict()`. Under
    `lenient()`: the preferred base and `relocate: false` (the relocation
    table is not read, `PE1003` — **delete `vect-image/src/relocs.rs`**, the
    header surgery is retired: a dump-saved-as-PE with a broken chain loads
    under `load` too, since wave 5 T8); a directory past `SizeOfImage` is
    dropped **whole** and named (`PE0002`, `Degraded`; `data_directory(i)`
    answers `None` — never a clipped prefix) — except the import and
    delay-import slots, which Windows walks by RVA alone: kept, the oversize
    `Size` a `Note` (`PE0017`), so `read_pe_imports` still answers. Measured
    at both widths: the memory manager maps such a file and `ntdll` loads it
    with `DONT_RESOLVE_DLL_REFERENCES`; strict `load` refuses it **by
    choice**, and which slots a full load reads is Task 9's per-directory
    oracle. A file that ends inside a section's raw range is mapped as far
    as it goes and named (`PE0008`, `Degraded`, the zeroed range in
    `image.truncated_ranges()`) — that one the loader does *not* do (three
    cuts measured, refused by the memory manager and by `ntdll` with
    `ERROR_BAD_EXE_FORMAT`), so it is an analysis leniency and says so.
    **A reader cannot tell mapped zeros from file zeros**: over a
    `MapWhatIsThere` image consult `diagnostics().degraded()` /
    `truncated_ranges()` before trusting any reader, or call
    `read_pe_exports_with_diagnostics(&image)`, which records a `Degraded`
    `PE0016` per table or string it read from a zeroed tail. The mapped
    header page keeps the file's slot numbers, so after `map_into` a guest
    and `mapped_data_directory` still see a dropped slot and the memory-side
    readers refuse it by their own bounds — `data_directory` is the
    authority for file-image readers. Never lenient: a section past the
    image, overlapping sections, .NET, `SizeOfImage` above the cap,
    `SectionAlignment` below a page (`PE0015` — a limitation of this loader
    on a file Windows raw-maps, not corruption). Every System32 file loads
    identically under both (799 files, bytes and diagnostics).
  - `image.diagnostics() -> &Diagnostics` (`rdex::diagnostics`): entries
    `Refusal { code, severity, subject, message }` with
    `Severity::{Refused, Degraded, Note}`; `refused()`, `degraded()`,
    `notes()`, `by_code("PE0002")`, `worst()`; `Display` is one line per
    entry, severity first. `Refused` never sits on an `Ok` — a refusal is
    the `Err`. `Refusal` is `#[non_exhaustive]`: build one with
    `Refusal::new(severity, subject, message, code)`. Codes are **stable and
    in three ranges**: `PE0001`..`PE0017` (this wave's refusals,
    degradations and notes; `diagnostics::REGISTRY` is the table, `PE0014`
    is the load config's Dynamic Value Relocation Table named as a `Note`,
    `PE0016` a read from a zeroed tail, `PE0017` an ignored import size), `PE1001`..`PE1013` (wave 5's `LoadNote`s, folded as
    `Note`s, codes unchanged — `load_notes()` still works and is the
    `PE1xxx` view), `PE2xxx` reserved for unpack notes (task 10). Filter on
    codes, not on sentences.
  - `PeLoadError`, `PeExportsError`, `PeExceptionError`: `#[non_exhaustive]`
    enums (match with a wildcard arm), `std::error::Error`, `Display` the
    same sentences as before substring for substring (your `base relocation
    table is malformed` match keeps working; move to
    `PeLoadError::MalformedRelocations { block_index, reason }` when you can).
    Typed doors beside every `anyhow` one: `read_pe_exports_typed`,
    `read_pe_exports_from_memory_typed` (+ `_with_notes_typed`),
    `read_pe_exports_with_diagnostics` (the exports plus a `Diagnostics`),
    `read_pe_exception_directory_typed`,
    `read_pe_exception_directory_from_memory_typed`,
    `mapped_exception_directory_typed`. `PeExportsError` names what the
    walker actually refuses (16 variants); an unsorted name table and an
    entry or name past the image are *notes* (`PE1008`, `PE1006`, `PE1007`),
    not errors. `PeExceptionError::NotSorted { first_unsorted, .. }` carries
    the exact index. `read_unwind_info` and `chain_parent` keep `anyhow`.
  - With `--features serde`, `Diagnostics`, `Refusal` and `Severity`
    derive `Serialize`/`Deserialize`.
- `.NET/CLI images are refused by design` (`check_not_managed`). The structure
  census now says **PE ignored 0 / minidump ignored 0**: every directory and
  stream a sample carries is read, compared or refused by name, and its
  `[leniencies]` section counts which `LoadNote` codes real files exercise.
  Guard CF tables are *read* (`PeLoadConfig`), not enforced.
- **Function seeds** (wave 6 task 2, items 9 and 10a — `rdex::pe_seeds`,
  re-exported at the root): `entry_points(&image) -> Result<Vec<Seed>>`
  is the list to hand `discover_functions` in place of "entry + exports":
  `Seed { va, kind: EntryKind }` for the entry point (`DllMain` on a DLL),
  every TLS callback, every `GuardCFFunctionTable` entry (`flags`, and the
  XFG hash when the entry's flag says there is one), the EH-continuation,
  long-jump and address-taken-IAT tables (the last is an IAT *slot*, not
  code — `kind.is_code()` is false, do not disassemble it), the PE32
  SafeSEH handlers, and the code exports — sorted by VA, deduplicated. On
  `vectre.exe`-class binaries this is where the 616 functions reachable only
  through pointer tables come from. **Every code seed is already inside an
  executable section** (`PeImage::is_code_rva(rva)`, a page bitmap built at
  load — use it as your `is_executable`); an entry outside code is dropped
  and named in `entry_points_with_diagnostics` (`PE0018`, `Degraded`).
  `EntryKind` is `#[non_exhaustive]`; task 3 added the C++ funclets
  (`CxxFunclet { kind: CxxFuncletKind }`, below). The
  Guard tables themselves: `pe_load_config::read_guard_table(&image,
  GuardTable::…)` (stride from `GuardFlags` bits 28..31, one stride for all
  four; ceiling `MAX_GUARD_CF_ENTRIES`) and `read_se_handler_table`. XFG:
  no compiler on the reference host emits hashes under `/guard:xfg` (the
  flag is deprecated); the reader is measured on the Windows SDK's
  `dxil.dll` (536 of 544 entries, 2026-11-06), `appverifUI.dll`'s SDK build
  of 2026-11-04 having no XFG.
- **`__try` scope tables** (10a): `pe_exception::scope_table_of(memory,
  base, &unwind_info, &resolver) -> Result<Option<ScopeTable>>` for a
  handler the resolver names `__C_specific_handler` **or**
  `__GSHandlerCheck_SEH` (the `/GS` data comes *after* the table —
  measured, the brief had it before; `gs_handler_data_of` reads it);
  `ScopeEntry { begin, end, handler, jump_target }` with `is_finally()`,
  `filter_rva()`, `except_rva()`, `finally_rva()`. `HandlerKind` is the
  table of handler names (`CSpecificHandler`, `GsHandlerCheck`,
  `GsHandlerCheckSeh`, `GsHandlerCheckEh`, `GsHandlerCheckEh4`,
  `CxxFrameHandler3`, `CxxFrameHandler4`, `Other`); task 3's C++
  `FuncInfo` readers sit behind the same kinds (below). The resolver is yours:
  `handler_name_in_image(&image, &imports, &exports, &your_symbols, va)`
  follows an `FF 25` import thunk to its import name and answers an export
  by RVA — that names `__C_specific_handler` in every shipped DLL built
  against the DLL CRT; the `__GSHandlerCheck*` family is statically linked
  and nameless without a PDB, so without one those functions answer `None`,
  not a wrong table. **So is `__C_specific_handler` itself in a `/MT`
  binary** (the static CRT links `riscchandler.cpp` in as a local
  function): on a stripped `/MT` executable — the `vectre.exe` shape —
  `scope_seeds` reads no `__try` table until either a PDB names the handler
  or the handler is identified by its code shape — which task 3 added:
  `HandlerNames::resolve_or_identify` (`VECTRE-REQUESTS-STATUS.md` row 31,
  the C++ EH bullet below). Build one
  `HandlerNames::new(&image, &imports, &exports)` and pass
  `|va| names.resolve(va)` (or `resolve_with(&pdb, va)`) rather than
  calling `handler_name_in_image` per handler.
  `scope_seeds(&image, &resolver)` walks the whole `.pdata` and returns
  the filter and `__finally` funclets as `ScopeFilter`/`ScopeHandler`
  seeds; the `__except` landing pad is inside its parent's body and is not
  a seed. `ImageMemory::new(&image)` is the read-only `MemoryTrait` view
  that lets `read_unwind_info`, `scope_table_of` and `chain_parent` run
  over a file without mapping it.
- **C++ EH handler data** (wave 6 task 3, item 10b — `rdex::pe_cxx_eh`,
  re-exported at the root): `cxx_func_info_of(memory, base, &unwind_info,
  function_begin_rva, &kind_resolver) -> Result<Option<CxxFuncInfo>>` is
  the `scope_table_of` of C++ EH — `Some` for a handler the resolver places
  as `__CxxFrameHandler3`, `__CxxFrameHandler4`, `__GSHandlerCheck_EH` or
  `__GSHandlerCheck_EH4` (the FuncInfo RVA is the first four bytes of the
  handler data for all four; the GS data follows). `function_begin_rva`
  is the `RUNTIME_FUNCTION`'s `BeginAddress` and is load-bearing: a v4 IP
  map is relative to it. `CxxFuncInfo::{V3, V4}` give you `unwind_map()`
  (state → `to_state` and `UnwindAction`: none, a destructor with its
  object offset, or a funclet), `try_blocks()` (`try_low..=try_high`,
  `catch_high`, and each catch's `type_descriptor_rva` — `0` is
  `catch(...)` — `catch_object_disp`, `handler_rva`, v4 `continuations`),
  `ip_to_state()` (absolute RVAs), `max_state()`. A v4 catch funclet that
  has a `try` inside it has a FuncInfo of its own (`FuncInfo4::is_catch`,
  `frame_disp`); under FH3 the funclet's `.pdata` entry names the parent's
  FuncInfo again, so the same FuncInfo decodes from several entries.
  **Handlers without a name** — every `__GSHandlerCheck*`, the whole CRT
  of a `/MT` binary, Windows' own `ucrtbase.dll` — are identified by the
  measured shape of their code: hand `scope_table_of`, `scope_seeds` and
  `cxx_seeds` the resolver `|va| names.resolve_or_identify(va)` instead of
  `resolve`, and a stripped `/MT` executable reads its `__try` and C++
  tables (STATUS row 31). The shape table is per toolset layout (14.44,
  14.51/14.52, the Windows 11 CRT); a toolset it does not know answers
  `None`, never a guess — and `cxx_seeds`'s `Diagnostics` says which
  handler was identified how (`PE0030`). `cxx_seeds(&image, &resolver)`
  returns every catch funclet, unwind action and separated code segment as
  `EntryKind::CxxFunclet { kind }` seeds, held to code like the others; a
  FuncInfo the reader refuses is `PE0031` and that function's funclets are
  absent, named. On x86 there is no `.pdata`: `x86_eh_thunk(memory, base,
  thunk_rva)` reads the `__ehhandler$` thunk's `mov eax, <FuncInfo>` and
  `read_func_info3(.., Layout::X86Absolute)` decodes the absolute-pointer
  form; there is no `__CxxFrameHandler4` on x86. Every layout is
  transcribed from the CRT headers (`ehdata.h`, `ehdata4_export.h`), the
  varint from `ReadUnsigned`; measured against `dumpbin /unwindinfo` field
  for field on the fixtures and on the four CRT images really loaded.
- **Provenance and identity (wave 6 T4, 2026-09-19 — your items 7, 8, 17;
  audit D9, D10; the ledger has the rows):** every reader here works on the
  **file's bytes**, never on a mapped image, so it answers for files `load`
  refuses; each has a free function and a `PeInspect` method that takes the
  same `file` (`PeInspect` keeps no copy of the file — it is the
  no-allocation probe). **`PeInspect::from_bytes` no longer refuses a .NET
  image**; `PeImage::load` still does (`PE0006`), and
  `inspect.clr_header(file)?` is how you say ".NET" by name first.
  - `read_rich_header(file) -> Option<RichHeader { entries: Vec<RichEntry { tool_id, build, count }>, xor_key, expected_key, checksum_ok, offset, length }>`
    — `checksum_ok == false` is the erased/forged finding (reported, not
    refused); `None` means no `Rich` block with a masked `DanS` before it.
    `rich_hash(file) -> Option<[u8; 16]>` is the `pefile`/`richprint`
    convention (MD5 of the cleartext block). Held to `object`'s decoder and
    to `pefile` on nine System32 images; every key verifies.
  - `read_clr_header(file) -> Result<Option<ClrHeader>>` — `cb`,
    `runtime_version`, `metadata: (rva, size)`, `flags` (+ `is_il_only()`,
    `has_native_entry_point()`, `requires_32_bit()`,
    `is_strong_name_signed()`), `entry_point_token_or_rva`, and the six
    other `IMAGE_COR20_HEADER` directories. Held field for field to
    `ImageDirectoryEntryToDataEx(COM_DESCRIPTOR)` on `mscorlib.dll` as the
    host mapped it. `pe_clr::COMIMAGE_FLAGS_*` are the constants.
  - `overlay(file) -> Result<Option<(offset, len)>>` — after the last
    section's **raw** end (never the virtual end); the certificate table is
    inside it by construction and, on every signed System32 sample, *is*
    it exactly. A truncated file is an error, not `None`.
  - `checksum(file) -> Result<u32>` equals `imagehlp!CheckSumMappedFile`
    (12/12 files, `pefile.generate_checksum` agrees);
    `checksum_matches(file) -> Result<Option<bool>>` is `None` for a zero
    field. Both take `Result` rather than the sketch's bare values: a
    checksum of something that is not a PE is not a number rdex invents.
  - `security_features(file) -> Result<SecurityFeatures>` — `dynamic_base`,
    `relocations_stripped`, `aslr` (= both), `high_entropy_va`, `dep`,
    `no_seh`, `force_integrity`, `app_container`, `cfg` (header bit **and**
    `IMAGE_GUARD_CF_INSTRUMENTED` — `/guard:NO` at link leaves the load
    config's bit set and clears the header's, measured), `xfg`,
    `eh_continuation`, `rfg`, `retpoline`, `cet_compat`,
    `cet_compat_strict_mode` (the debug directory's `EX_DLLCHARACTERISTICS`),
    `safe_seh: Option<bool>` (PE32 only), `gs_cookie` (the load config
    names one — true even under `/GS-`, the CRT's), `gs_objects:
    Option<u32>` (`VC_FEATURE`'s `/GS` count: 21 with `/GS`, 17 with `/GS-`,
    libraries included), `dvrt`, `authenticode_present`, plus the raw
    `guard_flags` and `ex_dll_characteristics`. Held to ten `seh.c` builds
    with and without each switch. `#[non_exhaustive]`.
  - `read_dynamic_relocation_table(file) -> Result<Option<DynamicRelocationTable>>`
    — the DVRT, version 1, every relocation with its `symbol`, `kind`
    (`DvrtKind`), and for symbols 3/4/5 and absolute symbols the decoded
    `pages[].fixups[]` (`DvrtFixup::{ImportControlTransfer, IndirControlTransfer, SwitchtableBranch, Absolute}`,
    `.rva()`); function overrides, RF and ARM64 kinds are carried
    `undecoded` by size. Trailing zero words are padding, as `dumpbin`
    reads them — 3,900 fixups on `ntoskrnl.exe` equal its listing. Use it
    to exclude these sites from "unknown pointer" findings; `PE0014` names
    the table in `load`'s diagnostics.
  - `imphash(&image) -> Result<Option<[u8; 16]>>` (`None`: no import
    directory), `imphash_of(&[PeImport])`, `imphash_string(..)` — the
    `pefile`/VirusTotal convention exactly, `ws2_32`/`wsock32`/`oleaut32`
    ordinals resolved from `pefile`'s tables (`dbghelp.dll` imports
    `oleaut32` ordinal 6). Equals `pefile.get_imphash()` on 8/8 samples.
  - `authentihash(file, DigestAlgorithm::{Sha256, Sha1}) -> Result<Vec<u8>>`
    — the Authenticode PE hash. Equals the digest inside the signature on
    8/8 signed samples, and `WinVerifyTrust` returns 0 for each.
  - Ceilings: `MAX_RICH_ENTRIES`, `MAX_RICH_HEADER_SCAN`,
    `MAX_DYNAMIC_RELOCATION_TABLE_SIZE` in `rdex::limits`.
- **Anomalies, strings and resources (wave 6 T5, 2026-09-19 — your items
  18, 16; the ledger has the rows):**
  - `inspect.anomalies(file) -> Vec<Anomaly>` (and `read_pe_anomalies(file)
    -> Result<Vec<Anomaly>>`): what is odd about the file, each finding
    with the numbers that triggered it — `VirtualMuchLargerThanRaw`
    (executable sections only, ratio above 2.0 or no raw data),
    `WritableAndExecutable`, `PackerSectionName { family }` (the family is
    **evidence** from a cited list — Hexacorn's or Detect It Easy's —
    never a verdict; `.aaz*`/`.ncg*`/`.boot` are not attributed — no
    source names them), `HighEntropy` (above 7.2 bits per byte, over the
    bytes the loader copies), `EntryPointOutsideCode` (the same
    page-rounded rule as `is_code_rva` and `PE0018`), `EntryPointZero`
    (EXEs only),
    `SectionsOverlap`, `HeadersTooSmallForSectionTable`,
    `RichHeaderErasedOrForged`, `ManagedImage { il_only }`; every one has a
    `code()` (`PE0020`..`PE0028`, `PE0004`, `PE0006`), a `section()`, a
    `Display` sentence, and folds into `Diagnostics` as a `Note`.
    `#[non_exhaustive]`: match with a wildcard; under `--features serde`
    every variant round-trips through JSON (`ratio` is `null` for a
    section with no raw data). Deterministic order (image-level, section
    index, variant). The ten System32 samples report nothing; a 300 MiB
    image scans in 33 ms on 16 threads, 102 ms on one. Your "dump/packer
    mode" is a decision over this list, not something rdex makes for you.
  - `string_table(&resources, &image) -> Result<Vec<(u16, String)>, _>` is
    what `LoadStringW` returns on the emulated thread (every id once,
    sorted; empty slots omitted — the host returns 0 for those and for
    missing ids alike); `string_tables(..)` every block in every language
    (an `RT_STRING` leaf named by a string is skipped, as Windows skips it,
    and `string_tables_with_diagnostics` names it — `PE0029`);
    `resource_entries_of_kind(&resources, &ResourceId::Id(RT_RCDATA))`
    with sizes; `embedded_images(&image)` finds a PE (`MZ` + `PE\0\0` at
    its `e_lfanew`) or a ZIP / 7z / RAR header inside any leaf, by header
    bytes only — nothing is decompressed, `len` is a ceiling, and the scan
    stops at `MAX_EMBEDDED_IMAGES + 1` findings and refuses. Held to
    `LoadStringW` on 1,811 `.mui` files (163,433 strings). Note that an
    inbox DLL's strings live in `System32\<lang>\<name>.mui`, not in the
    DLL: its own tree has none, and the host serves them from the
    companion — decode the companion under the thread's UI locale and you
    get what the host's `LoadStringW` returns (measured end to end on
    `winhttp.dll` block 7).
- **Imports out of a dump, forwarders to the end, the API set (wave 6 T7,
  2026-09-19 — your items 14, 15, 22; audit D11; the ledger has the rows):**
  - `rdex::ApiSetMap` — `from_peb(&memory, peb, ProcessArchitecture)` reads
    `PEB.ApiSetMap` (`0x68` x64 / `0x38` x86, `rdex::api_set_map_pointer`)
    and the version-6 map behind it; `from_schema_file(&fs::read(schema_path)?)`
    reads the same map off disk (equal entry for entry on this host, 981
    entries); `resolve("api-ms-win-core-heap-l1-1-0", Some("kernel32.dll"))`
    is the loader's rule (hash with `HashFactor`, name compared over
    `HashedLength`, importer chooses among the values — six contracts map
    to `kernelbase.dll` for `kernel32.dll` and to `kernel32.dll` for
    everyone else). `None` for a non-contract, an unlisted contract, or one
    the schema maps to nothing (138 of 981). Retire your own schema parser.
  - `rdex::resolve_forwarder(&target, &modules, Some(&map)) -> Result<Option<(String /*module*/, String /*name or #ordinal*/)>>`
    follows a `PeExportTarget::ForwardBy*` to an address, contracts
    resolved through the map, depth 16, loops refused. **Pass the module the
    forwarder came from** with `resolve_forwarder_from(&target, Some("kernel32.dll"), ..)`
    when you know it — `kernel32`'s own forwarders into contracts need it
    for the loader's one-hop chain (the plain call reaches the same end in
    two). `modules(name)` gets lowercase `ntdll.dll`-shaped names and
    answers that module's `Vec<PeExport>` (cache it). All 411 forwarders of
    `kernel32`/`kernelbase`/`advapi32` end where `GetProcAddress` ends.
  - `rdex::read_pe_imports_from_memory(&memory, base)` /
    `read_pe_delay_imports_from_memory(&memory, base)` (task R2) — a dumped
    module's imports **as its image declares them**, through the file
    readers' own core: same libraries (contracts stay contracts), same
    names and ordinals, same slots, same order as `read_pe_imports` on the
    file. Use this first; use `rebuild_imports_from_memory` below when the
    descriptors are gone or when you want what the loader *bound*. A
    descriptor with no lookup table is not in the list — call
    `read_pe_imports_from_memory_with_notes` and hand each
    `ImportNote::iat_range()` to `rebuild_imports_from_memory`. A
    `PeImage` whose bytes came out of a process (`from_mapped_memory`, or
    one you tag `ImageSource::Dump`) is read the same way by
    `read_pe_imports`; `read_pe_imports_with_notes` /
    `read_pe_imports_with_diagnostics` (`PE0120`) say what it left out
    (fix round 1). The function map reads imports through
    `read_pe_imports_with_diagnostics`, so `FunctionMap::diagnostics()`
    now also carries `PE0120` for such an image and `PE0016` for an image
    loaded from a truncated file (`MapWhatIsThere`) whose import tables lie
    in the zeroed tail. A page the
    dump did not capture is `PeImportsError::Unreadable`, never an empty
    list: on a `MiniDumpNormal` dump expect a refusal for every module
    (whether `loader.memory_with_disk_images()` serves enough of the import
    tables to read them there is not measured: it withholds the IAT's
    pages by design).
  - `rdex::iat_range(&image)` / `iat_range_from_memory(&memory, base)` —
    directory 12 as `(rva, size)`, the range `read_pe_imports` holds every
    slot to.
  - `rdex::rebuild_imports_from_memory(&memory, base, iat, &modules, &exports_of)
    -> (Vec<PeImport>, Vec<u32>)` — a dumped module's imports **from its
    IAT alone**, by address through the loaded modules' exports: each
    `PeImport.library` is the module that owns the slot's value and `name`
    the export there (so `ntdll.dll!RtlAllocateHeap`, not the
    `kernel32!HeapAlloc` the file wrote — the loader followed the forwarder
    when it bound the slot); slots that resolve nowhere are the second
    element, never dropped. `exports_of` is
    `&(dyn Fn(u64) -> Option<Vec<PeExport>> + Sync)` — `|b| read_pe_exports_from_memory(&memory, b).ok()`
    over a `MinidumpMemory` is the usual one. `modules` is
    `ProcessTrait::list_modules()`. `_typed` gives `RebuiltImports` with
    every unresolved slot's value and, for an address exported under
    several names, the aliases. Measured on 17 System32 modules of a full
    dump with their descriptors destroyed: 5,449 slots, all equal to the
    files' imports followed to the end.
  - `rdex::find_iat_candidates(&memory, base, &modules, &exports_of) -> Result<Vec<(u64 /*va*/, u32 /*slots*/)>>`
    when directory 12 is gone too: runs of four or more pointer-sized slots
    into loaded modules' exports, any section, sorted by VA. Feed a
    candidate to `rebuild_imports_from_memory` as `(va - base, slots * width)`.
    `clmods.dll`'s stub IAT (`0x13c4000`, 9 modules, PE32) is the one
    candidate in the whole 12 MiB image with both directories zeroed
    (asserted, not printed).
  - `rdex::rebuild_delay_imports_from_memory(..)` — the delay-load
    descriptors are still in the image; each slot by address when the
    helper snapped it, from the descriptor's own name table when not.
  - **Since task ARCH-AUDIT-3c (2026-10-13; no signature changed, one new
    variant): the rebuild reads the delay-load directory through
    `read_pe_delay_imports_from_memory`'s own walk**, and every byte through
    the module source, so the two can no longer disagree about a directory.
    What moves for `rebuild_delay_imports_from_memory*`:
    - **`PeImportsRebuildError::DelayDirectory(PeImportsError)`** (new;
      the enum is `#[non_exhaustive]`): a directory the walk refuses is
      refused with the walk's own refusal, whose `Display` it is. It
      replaces what the rebuild said itself about the directory:
      `DelayNotRvaBased`, `DelayDescriptorIncomplete`,
      `TooManyDescriptors` and `StringTooLong` are no longer produced
      (match the walk's `PeImportsError` variants of those names, and
      `NameTooLong`, inside `DelayDirectory`), nor is `Unreadable` for a
      descriptor, a name or a name table (`DelayDirectory(Unreadable)`).
      `Unreadable` stays for a delay-load IAT slot, which only the rebuild
      reads.
    - **Refused where they were read**: a descriptor, library name,
      hint/name entry or string past `SizeOfImage` (the rebuild read the
      memory beyond it); a string that reaches `SizeOfImage` without its
      NUL (`StringUnterminated`); an empty import name (`EmptyImportName`;
      it was `Named("")`); a named thunk whose hint/name RVA is past
      `SizeOfImage` (`OutsideImage`) or wider than 32 bits (`ThunkNotAnRva`)
      — the rebuild resolved such a slot by address alone.
    - **The chain ends at an all-zero descriptor only**, the walk's rule:
      a descriptor with its name, IAT and name table zero but another field
      set was the end of the chain for the rebuild and is now read (and,
      naming no library, refused: below).
    - **Ceilings**: `MAX_IAT_SLOTS` counts the slots of the whole
      directory, not of each descriptor — a directory of many descriptors
      over long tables is refused `DelayDirectory(TooManySlots)` where it
      was read whole (work descriptors × slots: 402.9 MB and 6.1 s for
      2,048 × 1,024, now 70.3 MB and 0.74 s, debug build). A chain of
      exactly `MAX_IMPORT_DESCRIPTORS` descriptors and its terminator is
      read; the rebuild refused it.
    - **Order**: the descriptors, names and tables are all read before any
      IAT slot, so a directory refusal now comes before a missing IAT page
      of an earlier descriptor.
  - **`PeImportsError::NoLibraryName { image, which, descriptor }`** (new,
    ARCH-AUDIT-3c; the enum is `#[non_exhaustive]`), from every import and
    delay-load reader, file and memory doors: a descriptor (not the
    terminator) whose name RVA is zero names no library. Before, the walk
    read the DOS header there as the library's name (`MZ…`) and the rebuild
    answered `""`. A name RVA that points at an empty string is still read
    as `""`. **Since task R38.2 (2026-10-16) no reader produces it**: the
    import chain ends at such a descriptor and a delay-load one is left
    out, each named `Degraded` (`PE0121`, `PE0122`) — what the host does,
    measured (§0's R38.2 row).
  - **What the delay-load rebuild adds, since 3c** (your R38.3, answered
    2026-10-16; intended — the 3c brief's ruling, `e1caf8a0`): it reads the
    directory through the walk, so where the walk refuses, the rebuild
    refuses with the same error; where the walk succeeds, it still adds the
    by-address truth of each snapped slot (the export it landed on,
    aliases, unresolved slots). Call it **after** a successful walk to learn
    where a snapped delay slot really went — not instead of a failed one.
    The case of a module whose delay name table is not captured and whose
    IAT is was never served: before 3c the rebuild read slots by walking
    the name table, and an unreadable one was `Unreadable`, refusing the
    call.
  - `rdex::ImportDirectoryBuilder::from_imports(&imports, ThunkWidth::of(&image)).build(rva)`
    → `RebuiltImportDirectory { rva, bytes, directory_size, .. }` — the
    bytes to append as a new section at `rva` and to point directory 1 at;
    every `FirstThunk` is the image's **existing** slot, so the code's
    `call [rip+disp]` sites keep working. The host loader maps such a DLL
    and snaps every slot to `GetProcAddress`'s answer (measured). This is
    the dump-to-PE half of "as Scylla".
  - `MinidumpMemory::new` / `.regions()` are unchanged; the test now pins
    that every `Memory64List` region is a slice of the mapping (pointer
    identity), so a full dump costs its mmap and nothing else.
  - Ceilings: `MAX_APISET_ENTRIES`, `MAX_APISET_VALUES`,
    `MAX_APISET_MAP_SIZE`, `MAX_FORWARDER_DEPTH`, `MAX_IAT_SLOTS`,
    `MAX_IAT_CANDIDATES`, `MAX_IMPORT_DESCRIPTORS`, `MAX_IMPORT_NAME_LENGTH`
    in `rdex::limits`; errors `ApiSetError`, `ForwarderError`,
    `PeImportsRebuildError`, all `#[non_exhaustive]`; codes
    `PE0050`..`PE0053`.

- **Type recovery** (`rdex::rtti`, wave 6 task 6 — your item 12, done to the
  three ABIs a Windows binary carries). `recover_types(&image, symbols)` /
  `recover_types_from_memory(memory, base, symbols)` → `TypeInfo`: the
  classes with their names (demangled through the canonical crates; the
  raw name beside it), the direct bases (`Class::bases`) and the transitive
  list with complete-object offsets and depths
  (`hierarchy.all_bases(id)`), every vtable with its address point, its
  slots (typed: `FunctionEntry`/`MidFunction`/`Code`/`Foreign`/`NotCode`/
  `Vacant`/`TraitVPtr`/`Thunk`), why its run ended, its per-ABI raw header
  (`MsvcHeader { col_va, offset, cd_offset, .. }`, `ItaniumHeader {
  vcall_offsets, vbase_offsets, offset_to_top, typeinfo_va, group_start }`,
  `RustHeader { drop_in_place: Option<u64>, size, align, trait_path }`),
  its **linker name** (`??_7Multi@rdex_fixture@@6BSingle@1@@`,
  `_ZTVN2fx4LeftE`, `_ZTCN12rdex_fixture7DiamondE0_NS_4LeftE`,
  `impl$<T, Trait>::vtable$`) and where it came from (`SymbolSource::{Pdb,
  Computed, None}`), and every `??_R0..R4` / `_ZTI`/`_ZTS`/`_ZTV`/`_ZTC`/
  `_ZTT` object as a nameable `RttiObject`. What this means for your
  listing:
  - **Without a PDB**, MSVC vftables and every RTTI object are named by
    the compiler's own rule (held to the PDB's names on both widths of the
    compiled fixture, 34/34), Itanium groups by their typeinfo (55/55
    against clang's PDB, 0 disagreements against `libstdc++-6.dll`'s
    export table), Rust vtables are shape-only (`SymbolSource::None` —
    the honest answer, not `off_…`). **Slot names come from a PDB only**
    (`Slot::symbol`); without one the listing has the vtable's name, not
    the methods'.
  - `VTable::va` is what a vptr holds: the first method slot for C++, the
    **header's first word** for Rust.
  - An Itanium `_ZTV` symbol is at the **group start**
    (`symbol_va`), not at the address point; construction vtables are
    told from a base's own only by the VTT, else `VTableKind::Ambiguous`
    — never silently the class's own.
  - A virtual base's offset in the complete object is
    `resolved_in_complete_object` when the image settles it (MSVC: through
    the class's own locators; Itanium: the primary vtable's vbase word),
    `None` with a `PE0047` note otherwise. `ThroughVbtable` keeps `mdisp`.
  - Nothing here is a jump table: those are decoded from the code that
    uses them (item 13, task 6b).
  - x86 System32 DLLs are linked `/MERGE:.rdata=.text`; the MSVC reference
    scans read code sections too (their hits are structurally validated),
    the Rust and Itanium shape scanners do not (`RecoverOptions::scan_code_sections`).
  - Every refusal, ceiling and unresolved offset is a `Diagnostics` entry
    `PE0040`..`PE0049`; `PE0046` is the scan summary (what was read, what
    each ABI counted) — an image with no RTTI produces a number, not an
    empty list.
  - `ResolvedSymbol::demangled()` renders a resolved name through
    `demangle::any`; `PeSymbolizer` now finds a PDB whose RSDS record is a
    bare file name beside the module (every Rust binary's, `cargo test`'s
    own included).
  - **The demanglers cannot kill your process** (wave 6 task H1).
    `msvc-demangler` (the MSVC demangler then; `rdex-undname` since task
    DEMANGLE-UNDNAME, whose every resource is bounded in the crate itself)
    recursed once per pointer letter with no depth
    counter, and `cpp_demangle`'s counter assumes release frame sizes: a
    774-byte MSVC name overflowed a release build, a 69-byte Itanium one a
    debug build — a stack overflow, which `catch_unwind` cannot catch.
    Every call into the three crates (`demangle::{msvc, itanium, rust,
    any}`, and through them `ResolvedSymbol::demangled`,
    `itanium_symbols::class_name` and type recovery) now runs on a helper
    thread per calling thread whose stack is
    `limits::DEMANGLER_STACK_SIZE` (128 MiB reserved, three times the
    deepest recursion measured at the length ceilings in a debug build),
    never on yours. New refusals on the `#[non_exhaustive]`
    `DemangleError`: `TooLong` (past `MAX_MSVC_MANGLED_LENGTH` = 4,096 —
    MSVC's own decorated-name limit — or `MAX_MANGLED_LENGTH` = 65,536 for
    Itanium and Rust), `RenderingTooLong` (past `MAX_DEMANGLED_LEN`;
    Itanium and Rust stop *while rendering*, so a Rust v0 back-reference
    bomb no longer allocates a megabyte first) and `NoStack` (the helper
    could not be started — never a fallback to your stack). Renderings are
    unchanged. Cost, measured on `combase.pdb` (19,567 mangled names,
    release, five interleaved rounds): 0.087 s → 0.110 s on one thread
    (about 1.2 µs a name, ×1.26), 0.033 s → 0.044 s on eight (×1.33).
  - Ceilings in `rdex::limits`: `MAX_RTTI_CLASSES` (200,000),
    `MAX_RTTI_VTABLES` (500,000), `MAX_RTTI_BASES_PER_CLASS` (1,024),
    `MAX_RTTI_NAME_LENGTH` (4,096), `MAX_RTTI_TREE_DEPTH` (64),
    `MAX_VTABLE_SLOTS`, `MAX_ITANIUM_PRELUDE_WORDS`, `MAX_VTT_ENTRIES`,
    `MAX_RTTI_CANDIDATES`, `MAX_RTTI_DIAGNOSTICS_PER_CODE`,
    `MAX_HIERARCHY_PATH_DEPTH` (64), `MAX_HIERARCHY_PATHS` (4,096) and
    `MAX_HIERARCHY_PATH_STEPS` (1,000,000) —
    **`paths_to` is bounded in the answer *and* in the work**: the first
    two bound what comes back, the third bounds the search itself, which
    they do not (a target that is unreachable leaves the path count at zero
    while the walk enumerates the whole path space). `try_paths_to` tells
    you which bound it hit rather than handing back a short answer; a base
    chain at or past the depth cap is **named** at scan time (`PE0042`) —
    named, not refused: the classes are still reported — so a hostile file
    can turn a listing neither into a stack overflow nor into a hang. The
    transitive-base list is a list of *subobjects*, so a base reached by
    two paths is two entries and a diamond-rich graph is exponential in the
    answer: `MAX_RTTI_BASES_PER_CLASS` bounds it, on both ABIs, and says so
    (`PE0042`) —
    `MAX_RTTI_SLOTS_PER_IMAGE` (4,000,000, the joint slot budget) and
    `MAX_DEMANGLED_LEN` (65,536, on the *returned* name).
  - A name rdex cannot render **correctly** is not rendered at all. Until
    wave 6 task DEMANGLE-UNDNAME, `msvc-demangler` turned the `__unaligned`
    and `__restrict` pointer modifiers into a different type, so
    `demangle::msvc` refused those descriptors (a `PE0040` note, raw name).
    The demangler that replaced it, `rdex-undname`, renders them as dbghelp
    does (`.PEFAU_ITEMIDLIST@@` → `struct _ITEMIDLIST __unaligned *`,
    `.PEIAUFoo@@` → `struct Foo *__restrict`), so that refusal is gone and
    the one `mfc140u.dll` name at each width it held back now has its type.

- **Pointer tables** (`rdex::pointer_tables`, wave 6 task 6b — your item
  13; "if this is not rdex, say so": it is, here). `pointer_tables(&image,
  types: Option<&TypeInfo>, functions: &[PeRuntimeFunction])` /
  `pointer_tables_from_memory(memory, base, types, functions)` →
  `Vec<PtrTable { va, header_va, slots, shape, ended_by, section, writable }>`,
  sorted by VA (`header_va` is where the table's words begin — the COL
  pointer, the Itanium offsets, the Rust `[drop, size, align]` — and `va`
  the first slot); `jump_tables_in(&image, &function)` is the
  per-function question a decompiler asks. Each has a `_with_diagnostics`
  twin (typed `PointerTablesError`, `PE0060`..`PE0067`). **Replace
  `vect-analysis/src/discovery.rs::pointer_table`'s walk with this**: that
  walk stops at a Rust vtable's `size` word; here a vtable is taken whole
  from type recovery (`TableShape::RustVTable { size, align, methods,
  drop_in_place, trait_vptrs }` — `slots` are the words after the header,
  the null drop slot of a `Copy` type and the trait-upcasting pointer
  included — and `MsvcVTable { col_va, class, vtable }`,
  `ItaniumVTable { typeinfo_va, class, vtable }`, `Vtt { class }`: the ids
  index the `TypeInfo` you passed, `None` when you passed none). What the
  data scan cannot attribute is `FnSlice { len, origin }` (two or more
  slots, every one a function entry **by evidence** — a `RUNTIME_FUNCTION`
  begin, a call target, a Guard CF entry, an export, the entry point, a TLS
  callback, a vtable slot; `origin` names the TLS callback array or the
  load-config structure) or `Unknown { code_slots, entry_slots }` (code no
  evidence names an entry — what a table of case labels no decoded dispatch
  claimed looks like, in a leaf as anywhere). A single code pointer is not a
  table: it is counted in the `PE0064` summary ("lone code pointers") and
  not reported (`kernelbase.dll` has 53,857 of them, one-field records).
  **The data scan never says `JumpTable`.**
  - **Jump tables come from the code.** Each function is decoded once
    (iced), indexed, and every indirect jump followed back to the table's
    address, its entry encoding (`JumpTableKind::{RvaFromImageBase,
    RelativeToTable, Absolute32, Absolute64, ByteIndexed { index_table_va,
    index_len, entries }}` — `RelativeToTable` is clang's, GCC's and
    rustc's shape) and its index. A table read by several dispatches is
    **one** table: `JumpTable { kind, sites: Vec<JumpSite>, holes }`, each
    `JumpSite { index: IndexRule, through_stub, base_inferred, function }`.
    `IndexRule { index_register, index_width, signed, bias, bound,
    bound_source, dispatch_site, entry_width, index_entry_width }`: case
    value `bias + i` goes through entry `i` for `i` in `0..=bound`.
    `bound_source: BoundSource::{Compare, CompareToBlock, StackSlot,
    SpilledRegister, Mask}` says where the bound came from — every source
    but `Mask` is exact; a mask bounds the value, not the table, so such a
    table also ends at the next table of its function and at the first
    entry that is not a target (`TableEnd::NotATarget`). **Every target is
    the first byte of an instruction of the function's decoded code and
    lies inside `function`**, or the table is not reported and `PE0060`
    names it. `function: FunctionExtent::Pdata { ranges: ExtentRanges }` (one shared, immutable allocation per function; reads as `&[(u64, u64)]`) is the primary
    `RUNTIME_FUNCTION` and every fragment chained to it
    (`UNW_FLAG_CHAININFO`, or `RUNTIME_FUNCTION_INDIRECT`); where `.pdata`
    vouches for nothing — x86 (pass your function ranges: x86 has no
    `.pdata`, and with an empty slice nothing is decoded), an x64 leaf (the
    code between entries is decoded for you), a range you passed that
    `.pdata` does not hold — it is `FunctionExtent::Derived { range, begin,
    end }`: the range the targets were actually held to, and the evidence
    for each end (`ExtentEvidence::{Caller, PdataBegin, PdataEnd,
    CallTarget, GuardCf, Export, EntryPoint, TlsCallback, VtableSlot,
    Padding, Section, Table}` — `Padding` is the code's own end, a `ret`,
    direct `jmp` or `jmp [rip+X]` tail call then `int3` up to an aligned
    start — never after a `jmp rax` dispatch, whose case blocks MSVC pads
    the same way; `Table` is an x86 table laid right
    after its function). `through_stub` is the `jmp rax` of a retpoline
    switch stub. `holes` are the positions whose entry is `0` (the slot
    holds `0` there and it is not an address): MSVC writes 0 for a case the
    code before the dispatch already excluded. `base_inferred: true` means
    the image base the RVA table is read through was not seen being set
    (a volatile register across a call, a callee-saved one written
    differently elsewhere) and the table was read on MSVC's idiom — kept
    only because every target then landed on an instruction of the
    function. An indirect jump that reads an indexed entry but whose shape
    does not complete (rustc's exhaustive `match` on an enum has no bound in
    the code at all) is `PE0061`, never guessed.
  - **COM**: `ComVTable { query_interface, subobject_offset, iids:
    Vec<ComIid { va, iid, interface }>, slots_bound: SlotsBound }` for a run
    whose slot 0 — through `sub rcx, N; jmp` thunks, which give
    `subobject_offset` — reaches a `QueryInterface` recognised **by its
    code**: it compares both 8-byte halves of the requested IID against IID
    constants outside the code, and answers IID_IUnknown (itself, by
    `InlineIsEqualUnknown`, or in the base class's `QueryInterface` it
    hands on to); and whose slots 1 and 2 take only `this` (an `AddRef` and
    a `Release` read no second argument) and where slot 1 is no QI-shaped
    method; a run also splits where a delegating IUnknown begins (three
    slots forwarding to offsets 0, 8, 16 of another object's vtable), so
    the previous vtable's QI-shaped last method never starts a claim. `iids` are the **object's**
    interfaces, not this vtable's (which one this vtable serves is not in
    the code); `interface` names a row of `KNOWN_INTERFACES` (22, held to
    the Windows SDK). **`slots` is an upper bound unless you pass
    symbols**: `slots_bound: SlotsBound::UpperBound` means a later vtable
    whose first slots the rule does not recognise can run on inside the
    list (measured 2026-09-22: 43 of combase's 195 claims, 26 of ole32's 102), so read
    the vtable's methods as a prefix of `slots`. Pass the PDB through
    `pointer_tables_with_symbols(&image, types, functions, &symbols)` (any
    `rtti::SymbolLookup`, a `HashMap<u64, String>` included) and every run
    also ends where a symbol begins another object (`TableEnd::Symbol`),
    `slots_bound: SlotsBound::Symbols`: the list ends at the next symbol your
    lookup names — exact where it names every vtable, and a vtable it names
    no symbol for (a template's) can still run on inside the list.
    Measured with the PDBs of ten System32 DLLs: **779 claims, every one at
    a `QueryInterface`-first vftable** (a `??_7`, a C-style object's static
    vtable, or a template's vftable the PDB names no symbol for), **none
    running into the next**; recall by DLL — combase 178/889, ole32
    102/294, WindowsCodecs 381/382, msctf 72/216, ExplorerFrame 13/743,
    twinapi.appcore 15/1,849, user32 1/1. **Low recall on WRL code is the
    rule's stated limit, not a bug**: WRL's `RuntimeClassImpl` and a
    table-driven `QISearch` compare nothing inline, and their vtables are
    the `FnSlice`/`Unknown` they look like. x64 only. A C++ COM class built
    with RTTI is its `MsvcVTable`.
  - **Rust vtables, precision** (a behaviour change in `rtti`, Task 6's
    reader, that 6b republishes): a header whose `size` is not a multiple of
    its `align` is refused under `PE0040` (the Rust Reference's type-layout
    rule), a vtable is read only in a read-only section, and no slot may be
    a label inside a function. An image that names its producer (a Rich
    header whose key verifies, or the MinGW-w64 runtime's strings) and has
    **no Rust evidence** (`/rustc/`, `library/core/src/`, the `unwrap`
    panic messages) has every Rust-shaped header refused by name: 0 Rust
    vtables on libcrypto (was 532), libssl, coreclr (was 1), mshtml (was 7)
    and esent (was 5); recall held — 682 on the Rust test binary through its
    own fat pointers, 20 on `win32kbase_rs.sys`. The stated limit: a Rust
    image linked by `link.exe` with `panic_immediate_abort` and remapped
    paths leaves no such string, and its vtables are refused by name.
  - **Ceilings**: `MAX_POINTER_TABLES` (1,000,000) and
    `MAX_POINTER_TABLE_SLOTS_PER_IMAGE` (4,000,000 slots over every table of
    the image) are charged **before** a table or slot is allocated, and the
    image is refused whole above them (`PointerTablesError::TooManyTables`
    / `TooManySlots`); many dispatches reading one table hold it once.
    `MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE` (2^24) bounds the reading
    itself, refused tables included: past it the remaining dispatch sites
    are not read — their tables neither held nor refused — and one
    `PE0063` degraded diagnostic says how many. No real image here comes
    near it (the most, measured 2026-09-22: 12,484 for x64 `chakra.dll`,
    39,677 for SysWOW64 `chakra.dll` scanned with its Guard CF ranges as
    function ranges — some 420 times under); a `PE0063` naming it means a
    file built to make the scan re-read one table from many functions.
  - The types above are new in this wave (not in the semver baseline), so
    none of this is a break; `PtrTable` and the enums are
    `#[non_exhaustive]` and serde-derived under the feature.

- **Type recovery and pointer tables over a module with holes** (task
  ARCH-AUDIT-3d, additive). Both readers now have one body for the file door
  and the memory door, so a module read back out of a dump answers the same
  through either door. What you can now see, and what to match on:
  - **`VTableEnd::NotRead { at }`** and **`TableEnd::NotRead { at }`** (new
    variants; both enums were already `#[non_exhaustive]`): a slot run or a
    data-scan run reached a word the module's source does not hold — a page
    the dump did not capture — and ends there. Before, such a word read as
    zero and the run ended `NotCode { value: 0 }` / `NonPointer { value: 0 }`,
    a value nobody read. Treat the table as a prefix.
  - **`PE0090` (`mapped-page-absent`, Degraded) from the pointer-table scan**:
    one per range of a section the source does not hold ("… no table was read
    in it …"), and one per jump table that lies over such a range ("jump table
    not held": not read, so neither held nor refused — before, it was checked
    from zeros and refused as `PE0060`).
  - **`PE0066` from the pointer-table scan** for an `UNWIND_INFO` flag byte or
    an indirect `RUNTIME_FUNCTION` the source does not hold: the chain is
    named as refused, where it was "not chained" / "holds no entry" in
    silence.
  - **`PE0046` Degraded from type recovery**, on both doors: a missing page
    ("… nothing in it was read … ends there (VTableEnd::NotRead)"; the file
    door over an image read back out of memory named none before), and a fact
    of the image that could not be read — "the Guard CF function table was
    not read …", "the base relocations were not read …", "the Rich header's
    window (to e_lfanew) was not read …", "the export directory was not read
    …". These were lost in silence before (E6).
  - **`pe_load_config::read_guard_table` and the other load-config readers
    refuse** a structure or a Guard table whose bytes the image does not hold
    (an image read back out of memory without that page), naming the range;
    before they read the page as zeros (a Guard table then came back empty).
    An entry of five zero bytes is no longer returned as an entry.
  - **Type recovery's code scan decodes up to its ceiling** rather than
    refusing a code segment that would pass it:
    `limits::MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE` (new, 1 GiB =
    `MAX_IMAGE_SIZE`). On `msedge.dll` (`.text` is one segment of 283 MB) both
    doors now find 66,458 vtables without RTTI; the file door found 2 before.
    If the ceiling is ever reached, `PE0046` names it and the answer is
    partial, never empty.

- **The symbol map without a PDB** (`rdex::function_map`, wave 6 task 11 —
  the owner's workload: samples, release builds and dumps, where there is
  no PDB). `FunctionMap::of(&image, types: Option<&TypeInfo>) -> FunctionMap`
  (never fails: a table its reader refuses is left out and named, `PE0091`,
  and the map is built from the rest) and
  `FunctionMap::of_mapped_memory(memory, base, types) -> Result<FunctionMap>`
  for a dump's module. `functions()` → `Function { start, extent:
  Option<Range<u32>>, fragments: Vec<Range<u32>>, name: Name, source:
  NameSource, evidence: Vec<Evidence> }`, sorted by start (RVAs); `data()` →
  `DataSymbol { start, extent, name, source, kind: DataKind }`;
  `lookup(rva) -> Option<Hit::{Function, Data}>` (a start a table names wins
  at its own address, then a `.pdata` extent or chained fragment, then a data
  symbol), `function_at`, `function_containing` (the `.pdata` answer alone),
  `function_starting_at`, `data_at`, `name_of(&function)`. **Extents** are
  `.pdata`'s — the primary's `Begin..End`, every `UNW_FLAG_CHAININFO` /
  `RUNTIME_FUNCTION_INDIRECT` fragment joined to the primary in
  `fragments` — and are `None` wherever nothing measured one: every PE32
  function (no `.pdata`), an x64 leaf with no unwind entry, a start a table
  names inside another function. Never an estimate. **Starts**: the
  `.pdata` primaries, the entry point, TLS callbacks, Guard CF entries,
  SafeSEH handlers, exports, the scope-table and C++ EH funclets, every
  `UNWIND_INFO` handler, and the code slots of the vtables in the
  `TypeInfo` you pass — `Evidence` lists each reason. **Names**, first wins:
  `Name::Exported` > `ExportedOrdinal` (`#n`) > `HeaderDerived`
  (`DllEntryPoint` / `start`) > `TlsCallback` (`TlsCallback_n`) >
  `ImportThunk` (a `jmp [slot]` through an import's IAT slot) >
  `VtableSlot` (`Class::vftable[n]`, only when one class hierarchy claims
  the function at one slot) > `Synthetic` (`sub_<VA>`, IDA's spelling); the
  `NameSource` says which table; **every** other name at the start is in
  `Function::aliases` (with its source), and among several exports the
  primary is the **highest ordinal** — the rule the reference PDBs agree
  with most (726 of 740 shared addresses; lexically first 678).
  `Function::names_at(base)` lists them all. **Data**: `??_7`/`_ZTV` vtables at their
  symbol address and every `??_R*`/`_ZT*` object, `__imp_<name>` per IAT
  slot, `__guard_fids_table` & co., `__safe_se_handler_table`,
  `_load_config_used`, `_tls_used`, `TlsCallbackArray`, `ExportDirectory`,
  data exports. **Measured** against the PDBs of eight System32 DLLs
  withheld while building (`tests/function_map_host_oracle.rs`,
  `RDEX_REQUIRE_FUNCTION_MAP_ORACLE`): 92.5% of the PDBs' functions at the
  right start from the tables alone, 96.9% of shared extents exact (the rest
  the PDB counting the chained fragments after a primary as one range), 0
  false starts unexplained, 0 misses a table names; the 3,034 misses are
  functions no table names (leaves); SysWOW64 `ntdll` 51.2% from SafeSEH,
  Guard CF, exports and the header. `PeImage::from_mapped_memory(memory,
  base)` (new, `ImageSource::Mapped`) is how a dump's module becomes a
  `PeImage` for every reader here: the bytes are taken as relocated for
  where they sit, **never relocated again** — the mapped header's
  `ImageBase` is not evidence (a DLL without `DYNAMIC_BASE` loaded at a
  taken base keeps its preferred base there, measured). A copy moved
  elsewhere is `PeImage::from_mapped_memory_moved(memory, base,
  relocated_for)`. `FunctionMap::of_with_type_recovery(&image)` runs type
  recovery for you and names its refusal (`PE0091`) instead of dropping
  the vtable names; `FunctionMap::build_work()` is the step count the
  `O(n log n)` bound is held to; `function_map::import_spelling(library,
  &ImportName)` is the one spelling of an import (`LIB#n` by ordinal).
  `PeImage::entry_point_rva()` is new. Type recovery's import list comes
  from `read_pe_imports` now (its own walk is gone), so an import directory
  that reader refuses is a named `PE0046` degradation in `TypeInfo`.
- **An image read back out of memory: holes are refused, never zeros**
  (tasks ARCH-AUDIT-3a, 2026-10-12, and ARCH-AUDIT-3b, 2026-10-13; no
  signature changed). These apply only to an image from
  `PeImage::from_mapped_memory*`. A loaded file (`PeImage::load*`) has no
  absent range and answers exactly as before.
  - **`ByteSource` (3b, O2): `Unmapped` → `Absent`.** A page the memory did
    not hold that lies **outside every section** (past the last section
    inside `SizeOfImage`, or between two sections) was `Chunk::Unmapped`
    through `chunk_at` / `chunks` / `read_into` / `slice`
    (`GapKind::Unmapped`). It is now `Chunk::Absent` (`GapKind::Absent`),
    as such a page inside a section already was. PE0090 always said "the
    image's ByteSource answers it Absent"; now that is true everywhere. A
    consumer that matched `Unmapped` on a read-back image to mean "no
    section here" sees `Absent` for those pages: there are no bytes there,
    not zero fill. `Unmapped` still means space no section claims in a
    loaded file, and in a read-back image space no section claims that the
    memory did hold.
  - **`read_pe_exports*`, `read_pe_imports*`, `read_pe_delay_imports*` (3b,
    D3).** The file door over a read-back image now refuses a page the
    memory did not hold, under any directory, table or string the walk
    reads: `PeExportsError::Unreadable` / `PeImportsError::Unreadable`, the
    memory door's answer. It used to read zeros (a shorter or empty list,
    or another refusal built from zeros).
  - **`read_pe_debug_directory*`, `read_pe_exception_directory*` (3a, D3).**
    The same rule. A debug entry's page that is absent is `Unreadable`; a
    payload's page that is absent is that entry's `DebugPayload::NotRead`.
    An absent `.pdata` page is `PeExceptionError::Unreadable`. This includes
    a table that is also unsorted: the hole now wins over `NotSorted`.
  - **`PeExceptionError::UnsupportedMachine { image, machine }` (3a fix
    round 1, new variant, the enum is `#[non_exhaustive]`).** A PE32+ module
    whose `IMAGE_FILE_HEADER.Machine` is not AMD64 (0x8664) and that
    declares an exception directory is refused, through the memory doors
    and the `RtlLookupFunctionEntry` shim. Before, its `.pdata` was read as
    x64 entries; an ARM64 entry is 8 bytes, so that was wrong. A PE32
    module, and a module with no exception directory, are still "no
    table". A loaded `PeImage` is never PE32+ non-AMD64, because the loader
    refuses it.
  - **Still zeros:** `ImageMemory` (`image.as_memory()`) over a read-back
    image lends zeros over its absent pages, so a memory door run over
    *that* reads them as zeros. Read such an image through the file doors.
    This is open (item 2a). Closed by task ARCH-AUDIT-2a1 (O3, below).

- **The process snapshot's behaviour changes** (task ARCH-AUDIT-2a1,
  2026-10-16; no signature changed; facts version 23, after task R38's 22).
  Each is pinned by a test named below.
  - **O3: `ImageMemory` refuses a page a read-back image does not hold.**
    `image.as_memory()` over an image read back out of a memory
    (`PeImage::from_mapped_memory`) lent zeros over the ranges that memory did
    not hold (the "still zeros" line above); it now lends no region there, so
    a read fails as unmapped naming the address, `stretch_at` says `Absent`
    and `permissions` refuses. A file image is unchanged (it has no such
    range). **Emulation that reads such a page now faults** where it read
    zeros. Callers in rdex: `function_map` (the `.pdata` chain walk),
    `pe_exception` (unwind reads), `pe_seeds` (two), `pe_seh` (two),
    `virtual_calls` (the code memory). Pinned by
    `module_source::tests::image_memory_over_a_read_back_image_refuses_an_absent_page`.
  - **D1: the census and the call stacks hold a module's file to the
    section table the dump captured.** `census_of_dump`,
    `MinidumpLoader::call_stack_of`, `call_stack_of_with` and
    `thread_stacks_all` no longer read a file (its code, its `.pdata`) whose
    section table differs from the one the dump captured for the module; the
    census names the module with a `PE0262` refusal, and a walk that stops at
    such a module's table says `PE0262` in its `TableUnreadable` reason. A
    dump that captured no headers (`MiniDumpNormal`) is unchanged: identity
    alone decides there, as before. Pinned by
    `snapshot_parity_oracle::oracle::d1_*`.
  - **D2: the data map's cookie read holds the CRT module's file to the
    captured section table.** `data_map_of_dump_module` locates the CRT's
    `/GS` cookie through the CRT module's load config only when that file's
    layout is the captured one, and refuses (`PE0262` in the onexit table's
    reason) otherwise; the cookie's value was and is read from captured bytes
    only. Pinned by `data_map::dump::cookie_tests`.
  - **The new doors' `CURRENT` refuses every byte the producer did not
    capture.** `ProcessSnapshot::memory(OriginSet::CURRENT)` answers captured
    bytes only; a file byte is never current (the ruling of 2026-10-13). The
    old doors are unchanged: `memory_with_disk_images` (deprecated) answers
    exactly what it did, pinned by `rdex/tests/old_disk_view.recorded`.
  - **(c) An unwind record on a page a read-back image does not hold is
    named.** `FunctionMap` over an image read back out of a memory used to
    treat a `.pdata` entry whose `UNWIND_INFO` sat on an absent page as "not
    chained", silently; the entry is still a function of its own, and the
    map's diagnostics now carry a `PE0279` note naming the entry and the RVA.
    Pinned by
    `function_map::tests::an_unwind_info_on_an_absent_page_is_named_not_silently_unchained`.
  - **What D1 and D2 call "captured headers".** The layout check runs when the
    module's headers and section table can be read out of the dump. Headers
    captured in part, or captured and not readable as a PE's, count as not
    captured: identity alone decides, as for a `MiniDumpNormal` dump, and the
    file is used. (Review 2a1 B M6: stated here rather than coded; the new
    door's `SnapshotModule::layout_checked` says `NoCapturedHeaders` in both
    cases.)
  - **Fix round 1 of the task (2026-10-16), on the new doors only, nothing
    VectRE has used yet:** a piece's file is mapped only on a local fixed
    disk (elsewhere, read by positioned reads; fix round 2 changed how,
    below); the snapshot of a 32-bit process looks for a recorded
    `\Windows\System32\` path under `\Windows\SysWOW64\` first, as the
    process's loader did through the WoW64 redirector (identity still
    decides; the old view's search is unchanged); a producer edit the
    producer did not capture is the file's origin (or `NoFile`), never
    `ProducerEdit`, and a `PE0278` says so; a declared PEB fills only the
    refusals that prove nothing, and its `ProvenTeb` names no TEB (thread 0,
    address 0); `from_parts` refuses by name a module larger than `SizeOfImage`
    can say, an empty module or stack, an edit outside its module or over
    another, overlapping memory-map rows, an architecture its width cannot
    hold, a declared PEB past its world's width, and pieces past the
    snapshot's width; `of_minidump` names by `PE0278` every module whose
    loader entry point it cannot read; every struct-like variant of the new
    enums is `#[non_exhaustive]` itself, so match them with `..`.
  - **Fix round 2 of the task (2026-10-16), on the new doors only:**
    - **A deviation from the door shape you signed (§3.4).** A writable
      section's zero fill past its raw data is `Origin::FileInitial(Writable)`,
      like the section's raw bytes, and `SnapshotMemory::stretch_at` answers
      `Stretch::Held` over it, not `Stretch::Zero` as §3.4 said. The bytes
      read as zeros under `IMAGE`; only the promise without reading is
      weaker. (Review 2a1 A M5, fix-1 m17; not coded.)
    - **A declared PEB that is used says so.** Where the producer's
      declaration fills a world nothing in the capture proves or refuses, a
      `PE0278` note names it and says its `ProvenTeb` names no TEB
      (`thread_id` and `address` 0, documented on both fields).
    - **A WoW64 process through `from_parts` is held to `Bits32`.** A pieces
      list for a WoW64 process that holds any region at or above 4 GiB (the
      64-bit `ntdll` view, the 64-bit PEB and TEBs) is refused whole
      (`SnapshotRefusal::Pieces(BeyondAddressWidth)`) under
      `ProcessArchitecture::X86` with `AddressWidth::Bits32`, and
      `X86` with `Bits64` is `ArchitectureAndWidthDisagree`. Leave the
      regions above 4 GiB out of the pieces for your 32-bit client (they are
      not the 32-bit view); `of_minidump` notes the same condition in a
      `PE0278` instead of refusing. (Review 2a1 fix-1 m18.)
    - **A piece not mapped is read through a bounded cache, not kept.** On
      a share, removable media, a volume the query cannot place, or off
      Windows, `PieceMemory` reads a file through at most 8,192 windows of
      4 KiB, **32 MiB per `PieceMemory`** whatever the files' size (two
      snapshots hold two caches); fix round 1 read each such piece whole into
      private memory on its first touch. Over such a piece **`find_region` is
      `None`** (a window can be evicted while a lent slice would live): read
      with `read`, which `SnapshotMemory` now does for you (its `read` and
      `permissions` ask the backing, not `find_region`), and do not take
      `find_region(..).is_none()` to mean "not captured" (ask `is_mapped`).
      **A failed read is kept with its reason**: that piece reads as absent
      from then on (`read`, `stretch_at`, `permissions`), and
      `origin_at` stops calling it `Captured`. The R37.1 measurement that kept
      the mapping on a local fixed disk is in the task's report (Part 1).
    - **Captured spans are finer.** `origin_at` now ends a `Captured` span
      where the backing's held range ends (each dump memory range, each
      piece), not where merged captured ranges end: a walk of a minidump
      snapshot sees more spans (ORC-1a's full dump: 365 to 798 on x64), same
      bytes, same origins.
    - `SnapshotModule::edits` is sorted by RVA (it was the order handed in).

- **A loaded file's unmapped space: page-rounded, and a hole** (task
  ARCH-AUDIT-2a0 fix round 1, 2026-10-13; no signature changed, no facts
  version). The host commits a section only to its declared size rounded to
  a **page**, not to `SectionAlignment`, and the headers only to
  `SizeOfHeaders` rounded to a page: under an alignment above a page the
  rest of each extent is reserved and unreadable, like the space past the
  last section (measured on `SysWOW64\kernel32.dll`, 64 KiB alignment, in a
  live WoW64 process: six section slacks and the headers';
  `rdex/tests/loaded_image_host_oracle.rs`).
  - **`ByteSource` over a `PeImage`**: that slack was `Chunk::Zero`
    (`GapKind::Zero`) and is now `Chunk::Unmapped` (`GapKind::Unmapped`),
    the state the space past the last section already had. `image()` (the
    `SparseImage`), `as_memory()` and `map_into` are unchanged: they still
    hold zeros there.
  - **Which images**: of 34,028 `.dll`/`.exe` under System32 (recursively),
    SysWOW64, Program Files, Program Files (x86) and ProgramData (four
    app-execution aliases unreadable, OS error 1920), 15,584 have such
    slack: `SysWOW64\kernel32.dll`, and 15,583 that `PeImage` refuses to
    load (15,500 .NET assemblies, 83 ARM64 or ARMNT images). No image
    on this host has space past its last section. Every reader's answer
    over `SysWOW64\kernel32.dll` is unchanged (exports, imports, delay
    imports, debug, exception, load config, resources, seeds, SEH, TLS,
    type recovery, pointer tables, function map).
  - **Inside rdex** the readers' common read rule now refuses that space,
    and the space past the last section, as a hole instead of reading
    zeros with the `PE0016` taint. So a directory or a string that lies
    there is refused (`PeDebugError::Unreadable`,
    `PeExceptionError::Unreadable`, `PeExportsError::Unreadable`,
    `PeImportsError::Unreadable`, …) where it was read as zeros. No image
    on this host has one.
- **Function discovery II** (wave 6 task 11b): the map finds starts beyond
  its tables, each source shipped only where a rule keeps it free of false
  starts, measured against the PDBs it does not need
  (`tests/function_map_host_oracle.rs`): **x64 direct calls** — every
  `.pdata` function's ranges walked along their own control flow, every
  `call rel32` target a start (`Evidence::DirectCall { site }`; 1,715 PDB
  functions only this names on the eight reference DLLs, 0 false), **never a
  target `.pdata` already places inside a function** (a retpoline's call to
  its own tail, the kernel's RSB-fill chains: 2,312 on `ntoskrnl.exe`);
  **x64 delay-load stubs** — the `__imp_load_*` thunks, `lea rax,[slot]; jmp
  __tailMerge_*` with `slot` a delay-load IAT slot, read from the code so a
  dump and its file agree (`Evidence::DelayLoadStub { iat_rva }`; 743, 0
  false); **x64 relocated code pointers** — a `DIR64` relocation in
  **read-only** data, outside every slot the loader or the process rewrites
  (the IAT, the delay-load IATs, the Load Config's function-pointer slots,
  any writable section), naming code (`Evidence::RelocatedPointer { site }`)
  — **a start only when the image's Guard CF function table lists the
  target, a `Candidate` otherwise** (see the behaviour note below) unless the
  target is
  at or past its section's `VirtualSize`, is the first half of a
  `[section start, section end)` pair (ntdll's `SCPCFG*` bounds — a
  structural rule, no section name is consulted), lies in a data directory
  or data symbol, or lies strictly inside a `.pdata` range. Start coverage
  925 → **989 per mille** (40,324 of 40,758); the misses left (434) are the
  unreferenced class. The walk's decode budget is `min(256 MiB, 4 × the
  image's executable bytes + 1 MiB)`; **a map that reaches it is a short map
  plus a `PE0115` degraded diagnostic, never an error return**, so a caller
  that does not read `diagnostics()` sees only a smaller map. No real image
  measured comes near it: the worst ratio over the largest images on this
  host is 0.93× of the code (`mshtml.dll`), and `libclang.dll` (52.9 MB)
  runs at 0.85×.

  **Behaviour note (fix round 1, not a semver line): your seven are
  `candidates()` now, not `functions()`.** A relocated pointer proves a
  function only where the image lists its address-taken functions;
  `vectre.exe` has no Guard CF table, so every pointer the rules do not
  reject there — the seven among them — is published in
  `FunctionMap::candidates()` with its `Evidence::RelocatedPointer`, not in
  `functions()`. **A candidate is never also a start** (fix round 2): the
  tier is exactly what the map does *not* have, so it needs no
  de-duplication against `functions()` — measured on the 21:46 build, 203
  candidates, every one a function its PDB knows. The measurement behind
  the change: code sections that hold merged read-only data are pointed at
  too, and taking those pointers as starts gives 886 false starts on
  `ntoskrnl.exe`, 86 on `tpm.sys`, 74 on `mscories.dll` and 16 on
  `tcblaunch.exe`. Read `candidates()` beside `functions()` and decide with
  your own evidence; nothing else moved. **Tail jumps are not starts** (64 true against 137
  false, no rule found). **x86, since facts version 30 (published 2026-11-10): with
  x86 discovery on, which is the default, a candidate is a refusal record,
  not a likely function.** `FunctionMap::candidates() -> &[Candidate {
  start, evidence, reason }]`. Discovery promotes a call target, a relocated
  pointer or a code immediate to a start when its rules accept it; what the
  rules refuse stays in the tier with the rule that refused it in
  `Candidate::reason` (`InsideBody`, `ProposerDemoted`, `ScopeFunclet`,
  `JumpThunkTarget`, `ImportThunk`, `Overlap`, `BodyInconsistent`,
  `NotJudged`, `NotInGuardTable`, `Data`, ... with the witness address where
  the variant has one). Measured on the gate host's SysWOW64 DLLs against
  their PDBs (2026-11-01, when the caps below were set, and the same on
  2026-11-03), the candidates the PDB calls functions are ntdll 2 of 1,558
  (0.13%), kernelbase 37 of 3,985 (0.93%), kernel32 38 of 319 (11.9%),
  combase 86 of 4,921 (1.75%), ucrtbase 5 of 1,583 (0.32%) and user32 11 of
  572 (1.92%). These are the values the host oracle holds as caps on both
  numbers (`X86_CANDIDATE_RATCHETS` in
  `rdex/tests/function_map_host_oracle.rs`): a true candidate is a real
  function the rules refused, recall lost, so neither number may grow. **Do
  not use them as hints**: read `reason` to see why an address was refused,
  and take starts from `functions()`. The starts themselves, measured the
  same way (`X86_START_PR_FLOORS`, parts per million, floors): precision
  ntdll 998,393, kernelbase 1,000,000, kernel32 1,000,000, combase 999,321,
  ucrtbase 990,353, user32 1,000,000; recall ntdll 986,821, kernelbase
  952,302, kernel32 967,765, combase 975,956, ucrtbase 957,831, user32
  560,606 (version 29's map: ntdll 512,837, user32 282,174). Precision on
  ntdll and ucrtbase is below version 29's (1,000,000 and 991,412); the
  cause is declared in `docs/CLAIMS.md` (the x86 discovery section).
  **With `FunctionMapOptions::without_x86_discovery`** (and on a PE32 image
  whose Guard CF function table the reader refuses, `PE0091`, which gets a
  `PE0370` note saying discovery was not run) the tier is version 29's: the
  `call rel32` targets of a straight-line descent from the map's starts,
  each with `CandidateReason::Unproven`, measured then at SysWOW64 ntdll 774
  of 846 (91.5%), held-out kernelbase 97.5%, kernel32 93.9%, combase 99.8%,
  user32 97.8%, ucrtbase 65.4%; `clmods.dll` 3,393 candidates beside its 177
  functions. Those are hints, and only those. On x64 the tier holds the
  relocated-pointer offers above (203 on `vectre.exe`, 7 on this
  repository's Rust fixture; on the held-out
  Microsoft images the PDBs call none of `ntoskrnl`'s 105 a function, which
  is the point of the tier). **Your seven** (the 2026-09-22 audit:
  "a Rust vtable whose header rdex did not match") are not vtables: in the
  15:15 build they are `core::any::type_name<vect_db::decomp_query::*>`
  (0x140168F90..0x140168FE0, plus `…::structure` at 0x140168FF0, which a
  vtable slot already named) and `FnOnce::call_once<…io::error::…DEFAULT::
  closure_env$1,…>` — functions whose addresses sit in static data, offered
  through `Evidence::RelocatedPointer` (as candidates, see the behaviour note
  above); the Rust vtable header rule is not widened. `vectre.exe` against its own PDB (its
  21:46 build of 2026-09-22 — the figure moves with VectRE's builds): 938 per
  mille at start, 0 false starts from any source, and 203 candidates, every
  one of them a function its PDB knows.

- **`read_pe_seh_targets`** (`rdex::pe_seh`, wave 6 task 11b — your
  `rdex-requests-unwind-info.md`): `read_pe_seh_targets(&image) ->
  Result<SehTargets>` (and `_with(&image, &symbols)` for a PDB's names) →
  `SehTargets { handlers: Vec<u32>, functions: Vec<SehFunction>,
  diagnostics }`, `SehFunction { begin, end, fragments, flags,
  handler_rva, language_data_rva, handler_kind: Option<HandlerKind>,
  scope_table: Option<ScopeTable>, recognised: Option<ScopeRecognition> }`.
  Chained entries are handled as you described (the handler is the
  primary's); PE32 answers an empty `SehTargets` (use the SafeSEH table). A
  bad `UNWIND_INFO` is a `PE0110` entry, not a refused image. **What differs
  from the shape you proposed, and why**: the scope table is read **only
  when something says the data is one** — the handler's name (an import
  thunk, an export, your symbols), its code shape (the measured
  `__C_specific_handler`/`__GSHandlerCheck_SEH` bodies, which is how a
  `/MT` binary's nameless CRT is read), or, when neither knows the handler,
  the data's **structure** in every function naming it (count within
  `MAX_SCOPE_RECORDS`, every `Begin`/`End` inside the owning function,
  `HandlerAddress` 1 or code, `JumpTarget` 0 or inside the same function)
  — so you never receive four "code addresses" that are a C++ `FuncInfo`'s
  fields, and you need no `is_c_specific_handler_shape` of your own.
  `recognised` says which of the three decided. `SehTargets::scopes()` is
  your raw `Vec<(handler_rva, Vec<u32>)>` (four RVAs per record, as
  stored) for the recognised tables; `SehTargets::seeds(&image)` gives the
  seeds — every handler (`EntryKind::ExceptionHandler`), every filter
  (`ScopeFilter`) and every `__finally` (`ScopeHandler`). **Correction to
  the request: a scope record's `JumpTarget` is the `__except` block inside
  the same function, not a function start** — seeding it splits the
  function; and a `HandlerAddress` of `1` is the constant
  `EXCEPTION_EXECUTE_HANDLER`, not an address. `seeds` never seeds either.
  Held to `dumpbin /unwindinfo` with each image's PDB beside it
  (`tests/pe_seh_host_oracle.rs`, `RDEX_REQUIRE_SEH_ORACLE`): every handler
  of the eight reference DLLs, the `seh.c` builds (`/Od`, `/O2`, `/MT`),
  `cxx_eh.cpp` and `vectre.exe`; 1,609 scope tables record for record; 32
  non-scope handler groups shown to fail the structural test; 52 tables
  under the `_noexcept` handlers (`__C_specific_handler_noexcept` in
  `ucrtbase` and in a `/MT` build) recognised by structure where dumpbin
  itself prints none. **On `vectre.exe` this adds no start**: its two
  handlers are import thunks named by name (`__CxxFrameHandler3` for 3,185
  functions, `__C_specific_handler` for 2), both already starts, and its
  scope filters have `.pdata` — the seven dangling pointers were the
  relocated-pointer class above, not SEH. Ceiling
  `MAX_SCOPE_RECORDS_PER_IMAGE` (2^22); codes `PE0110`..`PE0113`.

**What changed in `PeSymbolizer` (wave 6 task 11)**: it answers from the
module's function map under the PDB — a PDB name always wins, the map fills
the silence — so an address a few instructions into a function now resolves
to that function (`sub_…`, an export, a vtable slot) with its offset instead
of module+offset, and `SymbolInfo::source` says which source answered (the
declared break in §0); `SymbolInfo::aliases` carries the other names. An
address in a chained fragment placed below its primary answers
`<primary>$chunk_<fragment VA>` with the offset from the fragment's begin,
so no two addresses answer the same name and offset (`ResolvedSymbol::offset`
says so). PE32 modules are analysed now (they were refused). The
export and import directories are read through `pe_exports` and `pe_imports`
with their ceilings; the private walkers are gone (GW-1: a `Base` of
`0xFFFFFFFF` panicked a debug build and named an export `#0` in release — the
host's `GetProcAddress` answers no ordinal of such a directory — and neither
directory had a ceiling). `function_map(base)` and `map_error(base)` expose
the map an answer came from. `read_pe_imports` / `read_pe_delay_imports`
now refuse, by name, a descriptor chain past `MAX_IMPORT_DESCRIPTORS` and a
directory past `MAX_IAT_SLOTS` slots.

- **Managed images: the .NET metadata tables** (`rdex::clr_metadata`, wave 6
  task 12 — for a sample that is IL, which the native readers see as one
  stub). `read_managed_image(file) -> Result<Option<ManagedImage>,
  ClrMetadataError>` (`Ok(None)`: a native image); `ClrHeader::read_metadata(file)`
  if you already hold the header (`PeInspect::clr_header`); `read_clr_metadata(root)`
  over the `BSJB` bytes alone (no IL headers, no entry point). A
  `ManagedImage` has `types` — each `ManagedType { token, flags, namespace,
  name, full_name, extends, enclosing, generic_params, fields, methods }`,
  `full_name` in reflection's spelling (`Ns.Outer+Inner`, the arity suffix
  kept: `` Box`2 ``) — and each `ManagedMethod { token, rva: Option<u32>,
  impl_flags, flags, name, signature, il_body, params, generic_params }`,
  `rva` `None` for an abstract, P/Invoke or runtime method, `il_body:
  Option<Result<IlBody, IlBodyError>>` the IL method header (`code_size`,
  `max_stack`, `local_var_sig`, …) for an IL body — **per method**: a body
  whose header cannot be read (encrypted in place, an RVA outside the file)
  is `Some(Err(IlBodyError::…))`, the method keeps its name, token and RVA,
  and the image carries a `PE0105` (Degraded) counting such methods; one bad
  body never costs the image its names (`ManagedMethod::il()` is the read
  header or `None`); plus `type_refs`, `member_refs`, `custom_attributes` (parent,
  constructor, value blob), `assembly`, `assembly_refs`, `module`,
  `entry_point: Option<Token>` (`Main`) and every table's `rows`/`row_size`/
  `offset`. Signatures and attribute values are **undecoded bytes** — names
  and shapes, not semantics; no IL decoding. Refusals are named
  (`ClrMetadataError::code()`: `PE0100` malformed, `PE0101` a `MAX_CLR_*`
  ceiling, `PE0102` a limitation — Portable-PDB tables, EnC indirection
  tables, `#JTD`) and nothing partial is returned; a coded index whose row
  does not fit 24 bits is refused (`CodedIndexRowOutOfRange`), as
  System.Reflection.Metadata refuses it, rather than masked into a real row. A name that is not UTF-8
  (obfuscators) is read with U+FFFD as `System.Reflection.Metadata` reads it
  and counted in `diagnostics` (`PE0104`). **For the function map**:
  `FunctionMap::of_file(bytes)` takes any PE — a managed one becomes one
  `Function` per method with an RVA (`Name::ManagedMethod { type_name,
  method }`, rendered `Ns.Type::Method`, `NameSource::ClrMetadata`,
  `Evidence::MethodDef { token }`, extent = the IL header and code, none for
  a body that could not be read), with a `PE0103` note saying it is managed
  and `map.managed()` holding every method, the bodiless ones too; a native
  one is `PeImage::load` + `of_with_type_recovery` as before. **Every
  `Function` now has `code: FunctionCode`** (additive): `Il` for a managed
  IL method — its start is a method header, not an instruction — and
  `Native` for everything else, a C++/CLI method whose code type is
  `Native` included. **For VectRE's functions-audit**: disassemble only
  `code == FunctionCode::Native`; an IL function's bytes decoded as x86 are
  noise, and in a mixed-mode image the two kinds sit side by side.
  **Named limitation for a mixed-mode (C++/CLI) image**: `of_file` maps it
  from its metadata alone — one `Function` per `MethodDef` row — so its
  native-only functions (CRT helpers, native exports, `.pdata` entries with
  no `MethodDef` row) are in **no** map this crate builds; `PeImage::load`
  refuses a managed image (`PE0006`), so the native tables are never read.
  A consumer that needs that half must map the image itself today; the
  `PE0103` note states the limitation on every managed map. Closing it is a
  follow-up task (let `of_file` union the two maps for an image whose CLR
  header is not `ILONLY`, which needs the loader to map a managed image). **Measured** against
  `System.Reflection.Metadata` row for row (`tests/clr_metadata_host_oracle.rs`,
  `RDEX_REQUIRE_CLR_ORACLE`): the fixture's builds and 481 managed assemblies
  this host ships, zero lines apart. `PeImage::load` still refuses a
  managed image (`PE0006`) — route one here instead.

**What changed for you outside type recovery** (one behaviour change, in
`PeSymbolizer`): `load_pdb_symbols` now looks for the PDB beside the
**module** as well as at the RSDS path and in the current directory. It is
what makes a Rust binary's own PDB load at all (the RSDS record there is a
bare file name), and it means `PeSymbolizer` will now find PDBs it used to
miss — more names, never different ones. If you relied on a module's
symbols *not* resolving, that is the line that changed.

#### CRT helpers by role and behaviour (`rdex::crt_helpers`; task R22, your R22, facts version 28, published)

**The door:** `crt_helpers(parsed: &ParsedImage<'_>, map: &FunctionMap, options: &CrtHelperOptions) -> Result<CrtHelpers, Cancelled>`.
`CrtHelpers { helpers: Vec<CrtHelper>, candidates: Vec<CrtHelperCandidate>, partial: Vec<CrtHelpersPartialReason>, diagnostics }`;
`CrtHelpers::at(rva)` finds a helper by its body, a thunk to it, or its import slot. Every type is in
`rdex::facts` (§6's CRT helpers row). `certify_at` (one body, one role) stays at `rdex::crt_helpers`.

**Kinds are roles, not names.** `CrtHelperKind::{StackProbe, AllocaProbe, AllocaProbeAligned { align: 8 | 16 },
SecurityCheckCookie, ReportGsFailure, GsHandlerCheck(HandlerKind)}`. The names each role is known by:
- `StackProbe`: x64 `__chkstk` and `_alloca_probe`; MinGW `___chkstk_ms` (both widths).
- `AllocaProbe`: x86 `_chkstk`, `_alloca_probe`, libgcc `___chkstk`, `__alloca`.
- `AllocaProbeAligned`: x86 `_alloca_probe_8`, `_alloca_probe_16`.
- `SecurityCheckCookie`: `__security_check_cookie` (x86 `@__security_check_cookie@4`).
- `ReportGsFailure`: `__report_gsfailure`.
- `GsHandlerCheck(..)`: `__GSHandlerCheck`, `_SEH`, `_EH`, `_EH4` (x64).

MinGW's and libgcc's spellings are identified only when an anchor and a certificate agree; they are not
measured on this host (no ground truth here).

**What decided the kind** (`Identity { tier, decided_by: IdentitySource }`):
- `Name { source: CrtHelperNameSource::{ExportTable, ImportDirectory, Symbols}, name }`: tier `Proven`.
  (`CrtHelperNameSource` and `CrtHelpersPartialReason` carry the prefix because `rdex::facts` already
  holds `function_map::NameSource` and `data_map::PartialReason`.)
- `Anchor { shape, sites }`: a call-site shape (`AnchorShape`) confirmed by the certificate's runs, tier `Inferred`.
- `HandlerShape(ShapeEvidence)`: a GS handler by its code shape.
- `MismatchTarget { checker_rva }`: the local function a certified cookie check's mismatch run left for.

A name decides the kind before an anchor, an anchor before a handler shape. A name never decides the effect:
the body is still run.

**Where the effect comes from** (`Effect`, the only part you should put into a summary):
- `Observed { abi, runs }`: every run lay inside the role's contract. That means **on the listed runs**, with
  their inputs in `runs` (`CertificateRun { inputs: RunInputs, ending: RunEnding, .. }`), not proven for every
  input.
- `ByName { abi }`: the role's contract, unverified. No run was made: an imported body, a handler, a body
  whose certificate could not run (below), or a run that left through an import.
- `Refuted { observed, contract, why, runs }`: a run left the contract. **No ABI is usable**: do not use the
  effect for summaries, and treat the call as unknown. It comes with `PE0333` (`crt-helper-name-disagrees`)
  when a name gave the kind.
- `Effect::usable_abi()` answers `Some` for `Observed` and `ByName` only.
- A `CertificateRun.uncovered` entry names an encoding the run executed that remu64's differential oracle
  does not check against the host: the effect was observed in an emulator that is not host-checked on it.
- Any sandbox can be detected by hostile code, so a body written to tell can pass as a role it does not play
  on real input. There is no host-execution oracle yet (a later task); R21's `Execute` default is the
  independent check.

**The contracts** (`HelperAbi { reads, may_clobber, flags_clobbered, sp, exit, stack_touch }`), measured
over every PDB-named body of System32, SysWOW64, the kernel images and the compiled fixtures:
- `StackProbe` changes nothing; x64 `__chkstk` saves and restores `r10` and `r11`.
- `AllocaProbe` and `AllocaProbeAligned` change `eax` and move the stack pointer down by `eax` (then align).
- **x64 `SecurityCheckCookie` changes `rcx`:** on every run it returned with `rcx = rol(K, 16)`, K the
  cookie. Your text "preserves everything except the flags" is wrong for `rcx`. x86 changes no register.
- An x86 alloca probe writes nothing at or above the stack pointer it was called with. It does write its
  own scratch below it and moves the return address, so "its only write in the new region is the return
  address" is wrong.
- `ReportGsFailure` never returns on a run: `NoReturnObserved` at `int 29h` code 2 or
  `RaiseFailFastException`, or `Unresolved` (below).

**Noreturn.** `ReportGsFailure`'s exit is `HelperExit::NoReturnObserved` only when a run reached a fast fail or
`RaiseFailFastException`. The Windows build's own `__report_gsfailure` (kernelbase, kernel32, ntdll, user32
and others) first captures the context into `.data` and through `RtlCaptureContext`, which no run models.
So it is answered with `IdentitySource::MismatchTarget`, effect `ByName`, exit `Unresolved { reached }` with
the stop named. A vcruntime body stops at `IsProcessorFeaturePresent`, also `Unresolved`. Take noreturn
from names first, as you do now.

**x64 frames.** On x64 the frame after `__chkstk` is already in the caller's `UNWIND_INFO` (`frame_facts`).
R22 adds the register effect. The stack-pointer effect matters on x86.

**Imports.** A helper called through an import slot is `HelperBody::Imported { slot_rva, library, name }`,
effect `ByName`. An import's name gives a role only when its library is a CRT or loader library:
- compared without case and without `.dll`;
- `ntdll`, `kernelbase` and `kernel32` exactly;
- `ucrtbase*`, `vcruntime*`, `msvcr*` and `api-ms-win-*` as prefixes;
- for a driver, `ntoskrnl.exe` and `win32k.sys` exactly (`win32kbase_rs.sys` imports `WIN32K.SYS!__chkstk`).

From any other library the import is a `CrtHelperCandidate` with `shape: AnchorShape::ImportCall` and
`PE0332`, naming the library. **For an `ImportCall` candidate, `rva` is the IAT slot, not a body.**

**An aligning stub that hands off to the plain probe (the N1 rule).** SysWOW64 kernelbase's
`_alloca_probe_8` and `_16` round the size and tail-`jmp` to the import `ntdll!_alloca_probe`. Such a stub is
answered as the aligning role when the anchor proposed that role, the rounding was checked on the runs,
and the import is a plain `AllocaProbe` from a CRT or loader library. Its effect is `ByName`, exit
`HelperExit::TransfersToImport { import }`.

**A body a limit kept from a verdict (N5).** A named body whose certificate hit a sandbox limit reads one of
two ways. Both carry `PE0335` (`crt-helper-certificate-budget`) and a `CrtHelpersPartialReason::CertificateBudget`:
- **No run could start** (no room in the sandbox, its arithmetic did not fit): the body stays a helper,
  identity by name, effect `ByName`.
- **A run started and was stopped at the limit** before it showed the role: the body is a
  `CrtHelperCandidate` with `shape: AnchorShape::Named` (or the anchor's shape, when an anchor proposed
  the body too) and the run's limit in its refusal. It is not a helper, because a run was made and did
  not show the role.

Both mean "undetermined because of the limit, not because of anything the body did". A missing input (an
image whose load config states no `SecurityCookie`) is not a limit: the answer is complete, the body
answered by name, `ByName`, with `PE0335` naming the missing field. Example: `tcblaunch.exe`'s folded
`__security_check_cookie` is `ret 0`; it is answered by name with a `ByName` contract whose "transfers on
mismatch" is false for that body. That is the `ByName` caveat above.

**Your symbols** (`CrtHelperOptions`):
- **`with_symbols(resolver)`** names an address only when a symbol **starts** there. Never pass a
  nearest-preceding lookup: the answer asks at interior entries too, where such a resolver would name the
  block after a check's `ret` as the check. When several symbols start at one address (identical-code
  folding), answer the first your source lists, not the one with a role's name. rdex's oracle takes a
  PDB's publics in global-stream order, then its procedures.
- **`with_symbol_list(list: Arc<[(va, name)]>)`** is the fast path. Give every symbol the resolver answers,
  with its name. The answer then asks the resolver only at the function map's starts, the exports, and the
  listed addresses whose name is a role's. It does not decode the code to find entries. Measured on
  SysWOW64, the named pass costs 0.50 to 0.72 of the function map's build (medians).
- **What the list refuses:** a listed `__imp_` name (it names an import slot, never a body), an address that
  is an import slot or inside the IAT directory, and an address outside the held bytes of an executable
  section. A caller's `__imp_` name is dropped on the resolver-only path too.
- **A list without `with_symbols` is ignored**: the list chooses where to ask, and the resolver names.
- **Resolver only, no list:** full coverage. Every run of the code is decoded whole to find the entries it
  asks at. Same answers as the listed pass on every L1 and L2 image; it costs more, bounded (under 30 ms
  per image measured).
- `ignore_image_names(true)` reads no export or import name (the oracle's blind pass); every kind then
  comes from an anchor and a certificate.

**Limits and codes.**
- `MAX_CRT_HELPER_CANDIDATES_PER_SHAPE` (32; `SmallN` a quarter) and `MAX_CRT_HELPER_STEPS_PER_IMAGE`
  (2^20), each `PE0334` and partial when reached; `MAX_CERTIFICATE_STEPS` and `MAX_CERTIFICATE_PAGES` per run.
- `PE0332` candidate refused (note), `PE0333` name disagrees (degraded), `PE0334` ceiling (degraded),
  `PE0335` certificate budget (degraded).
- `with_cancel(probe)`: a cancel is `Err(Cancelled)`, never a partial answer (§7).

**Measured** (`rdex/tests/crt_helpers_oracle.rs`, `RDEX_REQUIRE_CRT_HELPERS_ORACLE`, in the gate):
- L1, 25 System32/SysWOW64 images by their PDBs, and L2, the compiled fixture matrix (MSVC 14.44, 14.51,
  14.52 and clang-cl 22, x64 and x86): every PDB-named helper in the oracle's denominators answered on the
  named pass and on the blind pass, the exceptions pinned by name (an image whose load config states no
  `SecurityCookie`; two SysWOW64 `_alloca_probe_16` bodies outside the blind anchor windows).
- Blind precision 1.0, `PE0333` 0, nothing partial.
- The fuzz target `crt_helpers` (`rdex/fuzz`) holds every pass (image names on and off, your resolver
  alone, your list) to work, heap and CPU bounds linear in the bytes the image holds; its runs are dated
  in `rdex/fuzz/README.md`, and the gate replays its findings and seeds.
- Off-line, the FuncPEval corpus (`rdex/tests/crt_helpers_funcpeval.recorded`): 286 of 286 answered bodies
  per padding variant sit at a ground-truth function start. That corpus has no names, so roles are not
  checked there.

**R22b has shipped, as FACTS 38 (`c7ab52c8`, 2026-12-04):** `CrtHelpers::frames` names these helpers and
`x86_cxx_frame` reads a function's C++ exception data; see "x86 exception frames (FACTS 38)" near the end of this
document. What follows is the announcement as it was written. **R22b, separate and announced now.** x86 `_SEH_prolog4`, `_SEH_prolog4_GS`, `_SEH_epilog4`,
`_SEH_epilog4_GS`, `_EH_prolog3*` and `_EH_epilog3*` build or tear down the **caller's** frame (they move
`esp` and `ebp`). R22 does not identify them; task R22b covers them. Until then, the x86 frame of a function
that calls one (`__try`, `/GS` with EH, C++ EH under `/O1`/`/O2`) is unknown after the call, and summaries
that cross it should stay open.

**For R21 (stated now so R21's design adopts it).** A `call` or tail `jmp` whose target (after thunks, or
the IAT slot) is `CrtHelpers::at(..)` is **executed** in the probe environment by default. R21 checks what
it observes against `effect.usable_abi()`, a cross-check at new inputs. It is **modelled** only when it
cannot be executed, and only with a usable ABI: `sp` per `SpEffect`, every `may_clobber` register and the
flags poisoned, recorded as `Modelled`. Treat `may_clobber` as unverified after a modelled call. A
`Refuted` helper is never modelled.

### 1.5 The engine directly (`remu64::Engine`)

`Engine::<OwnedMemory>::new(EngineMode::Mode64)`, `Engine::new_memory(mode, mem)`,
`emu_start(begin, until, timeout, count)`, `emu_start_with_hooks(.., &mut hooks)`,
`reg_read`/`xmm_read`/`ymm_read` (panicking, for registers named in source) and
`try_*` (fallible, for registers that come from data). Hooks are a trait
(`HookManager`): `on_code`, `on_mem_*`, `on_mem_fault`, `on_prot_fault`,
`on_interrupt`, `on_port_in/out` (VMware backdoor probes land here),
`on_cpuid`, `on_rdtsc`, `on_xgetbv`, `on_descriptor_table_read`,
`on_system_register_read`, `on_invalid`.

**Mode32 count boundary for clients inspecting flags.** A direct word
`SHLD`/`SHRD` uses the low five count bits. At zero its destination and
status flags are unchanged; at exactly 16 its destination word becomes
the source word, with CF taken from the old destination. Do not rely on
the result for counts 17..31, or on AF/OF at count 16. The [public
single-step tests](../remu64/tests/shift_zero_count_test.rs) run without a
hypervisor; WHP is only used by the separate hardware qualification, recorded at `664e6f07` outside the repository.

**x87 compares that publish integer flags (both guest modes).** For
`FCOMI`, `FCOMIP`, `FUCOMI` and `FUCOMIP`, an empty logical operand with
invalid-operation masked yields unordered (ZF/PF/CF set), sets x87 IE/SF
and clears C1. Only the pop forms advance TOP. If invalid-operation is
unmasked and the compare would signal invalid, Remu64 instead returns
`UnsupportedInstruction`; do not interpret this as a completed comparison
or as delivery of a guest #MF. Valid comparisons with the mask clear
remain supported. Ordinary C1 behavior in the
[PE32 captures](../remu64/tests/fixtures/x87_compare32/README.md)
was measured on AMD, not on Intel. The
qualification record (taken at `aaac7e84`, outside the repository) does not extend to other x87 instructions.

**x87 conditional moves (`FCMOVcc`).** A false predicate does not suppress
an empty-operand stack fault. With invalid-operation masked, an empty
ST(0) or ST(i) writes the x87 indefinite value to ST(0), sets IE/SF and
clears C1; TOP and integer flags do not change. With invalid-operation
unmasked the engine reports `UnsupportedInstruction` instead of simulating
pending #MF delivery. When both operands are occupied the predicate selects
the full 80-bit value. The native observation and its reproduction were recorded at `2f423dc6`.

**Mode32 ARPL memory destination.** A selector that needs no adjustment
only requires read permission, even on a read-only page. When an adjustment
is needed, a failed two-byte write leaves the selector and ZF unchanged;
write and protection callbacks see the entry flags. A handled fault commits
the selector before ZF. The ordinary data-fault convention still applies:
save the instruction address to retry; RIP is the decoded fall-through.
From the unpacked SDK's `host/` directory, run
`cargo +stable test --offline --locked --test arpl_store`.
The native evidence and its limits were recorded at `0b7302db`.

**x87 partial remainder (FPREM/FPREM1).** A masked zero divisor or infinite
dividend produces the indefinite result and sets invalid, unless NaN handling
takes precedence. An unmasked invalid or denormal operand leaves both input
registers in place. In contrast, an unmasked tiny nonzero result completes
with a scaled binary80 result and underflow pending. In all three cases
FNSTSW/FXSAVE can observe the status before the next waiting instruction
reports #MF. Inspect status and data, not just the numerical output.
From the unpacked SDK's `host/` directory, run
`cargo +stable test --offline --locked --test x87_remainder_status`.
The scope, CPU capture and exact-rational checker were recorded at `17b8aaff`.
Do not assume bit-identical intermediate results for partially reduced inputs.

**x87 exceptions in guest code run by `rdex`.** A pending #MF now reaches the
guest's handlers, x64 and x86, with the `STATUS_FLOAT_*` code, the context and
the continuation Windows gives. Before, it ended the run with
`FaultsInUserMode`; with no handler it is now an `UnhandledException`. A bare
`remu64::Engine` still returns `FaultsInUserMode`.

**x87 integer and packed-decimal stores.** FIST/FISTP/FISTTP and FBSTP
publish the rounded result and sticky PE after a successful inexact store.
C1 reports an increase in the rounded magnitude, not the signed value.
A precision-unmasked store completes, including its requested pop; the
next waiting x87 instruction reports `FaultsInUserMode` (#MF). An
invalid-unmasked store checks destination write permissions first but does
not write or pop. It leaves IE pending (also SF for an empty stack).
Masked invalid conversions store the appropriate indefinite instead.

Clients can inspect the status with FNSTSW, clear the pending exception
with FNCLEX and resume at the waiting instruction without reissuing
the store. From the offline ZIP's `host/` directory, run
`cargo +stable test --locked --offline --test x87_store_retry`. The client
uses only guest instructions, mapped bytes, the public error and RIP.
A suppressed store never materializes a COW page or calls the data-write
hook; mapping or protection faults can still invoke the repair hook.
The hardware matrices and fault/repair checks were recorded at `8802c18b`.
This is not a guest exception dispatcher or a policy for all x87 arithmetic: `remu64`
has none, and the dispatcher that delivers a pending #MF to the guest's handlers is
`rdex`'s (above).

**x87 restored state and retry.** Guest control-word and state-image loads
canonicalize FCW; raw CPU-context interchange does not. After a restore,
FNSTSW reflects unmasked pending exceptions in ES/B. FNSTENV saves that
status before masking. Waiting x87 operations report a guest `#MF` as
`FaultsInUserMode` at the waiting instruction; FNSTCW, FNSTSW and FNCLEX
remain usable without waiting. `remu64` itself has no guest exception dispatcher;
under `rdex` the #MF reaches the guest's handlers (above). The hardware observations,
scope and regression tests were recorded at `2d940da5`.

**x87 stack rotations.** FDECSTP and FINCSTP clear C1 and rotate TOP modulo
eight; they do not erase the sticky precision flag. FNOP leaves C1 alone.
An ordinary PE32 hardware witness (recorded at `2d940da5`, outside the repository)
reaches C1 through FIST without importing a synthetic CPU state.

The historical ISA coverage census records CODE64
2283 encodings covered / 0 uncovered / 135 argued exemptions; CODE32 584
covered / 1551 twin-covered / 132 exempt / **0 residue**. AVX/AVX2/FMA/BMI/
SHA/AES/PCLMUL/x87/SSE4.2 implemented; **AVX-512 is refused by feature**
(an EVEX encoding returns `UnsupportedInstruction`, never runs on the VEX
handler). Privileged instructions fault as on silicon at CPL 3: `CLI`/`STI`
(since today), `IN`/`OUT` (unless a hook answers), `HLT`/`LGDT`/… are
`UnsupportedInstruction`. `POPF` at CPL 3 keeps IF/IOPL and clears RF, as the SDM says.

**Mode32 release status (2026-12-03): cleared for use.** The "do not promote" of 2026-11-28 (`8f36d6ef`) is
withdrawn. It asked for three things, and all three hold: the hardware test no longer refuses its inputs, the
four true Mode32 string groups (single, REP, REPE, REPNE) agree with the processor, and the unchanged strict
gate is green with them (`14c863dd`). They also agree at 20,000 draws a case.

Known weak spots in 32-bit code, as of the same date:
- **x87 exceptions and stack faults: fixed 2026-12-04, both modes.** Every x87 encoding leaves the state the
  processor leaves (`remu64/tests/x87_host_matrix.rs`). What changed for a caller:
  - an unmasked exception is pending in the status word and comes as `FaultsInUserMode` (#MF) at the next
    waiting x87 instruction; FCOMI and FCMOV used to refuse with `UnsupportedInstruction`;
  - an empty operand or a full stack gives the indefinite value with IE and SF, as on hardware;
  - FXSAVE and XSAVE carry the address of the last x87 instruction;
  - the x87 state is `engine.cpu.fpu`; its doc comment shows how to load and read all of it.
- **MMX is modelled** (task MMX, 2026-12): every MMX encoding computes on the x87 registers and is held to the hardware by the differential oracle, and `CPUID.(01H):EDX` bit 23 is set. A guest that tested that bit to choose a path now takes its MMX path. rdex's `IsProcessorFeaturePresent(PF_MMX_INSTRUCTIONS_AVAILABLE)` answers true to match. AMD's 3DNow! and `FEMMS` stay refused with `UnsupportedInstruction`. Until then MMX was refused, by design. Since task MMX 1.3 (2026-12-10), measured on the host: a pending unmasked x87 exception is taken (`FaultsInUserMode`, #MF) before any MMX instruction reads an operand, *except* the memory forms of `CVTPI2PS`/`CVTPI2PD`, which touch no x87 state and complete; and a faulting memory operand leaves TOP and the tags as they were.
- **A fault leaves the guest as it found it, on three more paths** (independent review of task 1.2, 2026-12-10; no API change):
  - `CowMemory`: a guest access whose last byte is `u64::MAX` (a read or write of `[-1]`, a qword at `-8`) now faults as `UnmappedMemory` with its kind, address and size, is offered to `on_mem_fault`, and restarts the instruction, as on `OwnedMemory`. It used to end the run as `InvalidArgument` with RIP past the instruction. A base backing that itself maps the top page stays refused by name, since copy-on-write cannot copy that page. An access that runs *past* `u64::MAX` (a qword at `-4`) is still refused as `InvalidArgument`, as before.
  - `ENTER` with a nesting level of 2 or more leaves RBP unchanged when its display copy faults.
  - `VMASKMOV`/`VPMASKMOV` check write rights over every permission run an element touches, so a store across a sub-page seam writes nothing and faults at the seam instead of committing the first elements.
- **`RDSSPD`/`RDSSPQ` are a NOP** (2026-12-10, from the `system.rs` mutation sweep; no API change). remu64 advertises no shadow stack (CPUID.(07H,0):ECX bit 7 clear), and the SDM executes RDSSP as a NOP while the shadow stack is off, so the destination keeps its value: `xor eax, eax; rdsspq rax` reads 0, "no shadow stack", as on this host. It used to write `RSP + 0x10000`, telling a guest that probes for CET that a shadow stack was active. `RDSSPD` used to be refused as unsupported.
- **`CLFLUSH`/`CLFLUSHOPT` of an unmapped or unreadable line is a fault** (2026-12-10, from the same sweep; no API change, a behaviour change). The SDM gives the flush a byte load's permission checks, so the engine now checks that one byte and offers a refusal to `on_mem_fault`/`on_prot_fault` as a one-byte `AccessKind::Read`; a hook that maps the page gets the flush retried once. The byte is not read, so `on_mem_read` does not fire. The address now goes through the engine's ordinary address computation (segment base, address-size wrap) instead of a private copy. It used to run on wherever the hardware faults. Checked against this host's processor (an access violation at `[0x10]`, both forms) and, in 32-bit mode, through the WHP worker.
- **`INT n` raises what Windows raises, at both widths** (2026-12-10, x86-parity A.1; a behaviour change, API addition `winapi::exceptions::STATUS_ASSERTION_FAILURE`). An `INT n` rdex did not recognise used to be a silent no-op: the thread ran on as if nothing had happened. Anti-emulation code tests for exactly that. In a run under rdex's Windows environment (`ExecutionController`, `FunctionExecutor`, the probe) every vector now gets the host's answer; the sandbox still ends its run on any `INT`, and a bare engine run without the environment still passes it to the caller's hook. The answers were measured on this host for all 256 vectors at x64 and WoW64 and is re-checked by `rdex/tests/int_vector_host_oracle.rs` on every strict gate.
  - **Most vectors** raise `STATUS_ACCESS_VIOLATION` at the instruction, with parameters `[0, all ones]`.
  - **`INT 3`/`CC`** raise `STATUS_BREAKPOINT`. The address is the byte before the next instruction, so `CD 03` reports its second byte, as Windows does. It used to report the `CD`.
  - **`INT 4`** raises `STATUS_INTEGER_OVERFLOW`.
  - **`INT 0x2C`** raises `STATUS_ASSERTION_FAILURE`.
  - **`INT 0x2D`** (the debug service) **no longer ends the run as fatal.** It raises `STATUS_BREAKPOINT` (parameter EAX, PC on the next instruction, address one byte further), or at x64 with EAX in {1, 3, 4, 5} an access violation with parameters `[1, EAX]`. A handler can now continue past it. Unhandled, it ends the run as `ProbeEnding::GuestException`, not as a hook error.
  - **`INT 0x2E`** is a system-call gate at x64, read like `SYSCALL`. In WoW64 it raises `STATUS_ILLEGAL_INSTRUCTION`.
  - **`INT 0x80`** is no longer treated as `SYSCALL`. It is an access violation, as on the host; only `0F 05` is a system call. A 32-bit guest has no system-call instruction.
  - **`INT 0x29`** still ends the run as `ProbeEnding::FastFail`.
  - **`keep_int3_as_no_op(true)`** still covers `CC` and `CD 03`, and nothing else.
- **A read-modify-write of an absent page: fixed 2026-12-04 (`f8c7209d`).** A refused in-place change of memory
  (`add [mem], eax`) is reported as a write, as the processor reports it; it used to be reported as a read.

Errors worth matching on: `EmulatorError::{UnmappedMemory{address,size,kind},
PermissionDenied{address,size,kind}, FaultsInUserMode(String), UnsupportedInstruction(String),
InvalidInstruction(rip), InvalidRegister(String), UnalignedMemoryAccess(u64),
DivisionByZero, EmulationStopped, HookError(String)}`. `FaultsInUserMode` is
"real hardware would raise here" — surface it as such; `UnsupportedInstruction`
is "remu64 has no handler" — a gap, report it upstream with the bytes.

**Reporting a trace outcome.** The `rdex` reporting example uses the
engine's observed stop cause, not the final RIP or number of trace records.
Only `RunStop::Until` is reported as reaching the requested address. It
records the attempted instruction address before fetch: a fetch error may
have no corresponding trace record, and a data fault can leave RIP advanced.
The error address reported by the memory backend is a separate value.

For a direct `Engine` client retrying a scalar `MOVBE` across a page boundary:
save the instruction address in `on_code`; on a data error, map the missing
page or correct the existing page's permission according to the error kind.
Use the saved instruction address as the next run's `begin`, not the block's
entry, the inaccessible byte, or the post-error RIP. Check the new run's
`RunStop`. The external-crate test
`movbe_test::split_movbe_faults_and_resumes_at_the_original_instruction`
checks both sides of the transfer and that an earlier instruction is not
replayed. This retry guarantee is not a blanket rule for arbitrary instructions
or hooks with external side effects.

**Exporting a stopped run.** Use `recorder.finish_for_engine(&engine)`
before editing or restoring CPU state. A stop at the entry address or a
fetch error before decode has no instruction records, but still has a real
16-, 32- or 64-bit mode and a final CPU snapshot. The older
`finish(&snapshot)` cannot infer that mode and defaults to 64 bits when no
instruction was observed. A write in a trace is an *attempt*, not proof that
the backing committed it. A repaired and restarted REP can have multiple
records at the same RIP. Cooperative cancellation does not interrupt a
memory backend or host callback that has not returned.

**Writing a trace to a file.** Use `trace.write_to(&mut writer)?` with a
`std::io::BufWriter<File>`, then call `writer.flush()?` before reporting success.
This writes the same bytes as `to_bytes()` without first building the entire
encoded file in RAM. It does not change how much memory the recorder uses.
On error the sink may contain a prefix; when replacing an existing capture,
write a temporary file and only publish it after successful write and flush.

**Reading many CPU states from an exported trace.** For one boundary, use
`trace.state_before(i)`. For a forward scan use `trace.visit_states(|i, cpu| ...)`
instead of calling `state_before` in a loop. The callback borrows the initial
CPU at index 0 and sees each subsequent boundary (including the final state)
after one more delta is applied. Even an empty trace has boundary 0. Return
`ControlFlow::Break(value)` to stop immediately, or `ControlFlow::Continue(())`
to keep scanning. Use the ordinal, not RIP, to distinguish restart attempts.

**Declining unsupported SIMD exception delivery.** Use
`engine.emu_start_checked_mxcsr(begin, until, timeout, count, &mut NoHooks)`
on each start or restart when a masked SSE result would be misleading. Match
`MaskedSimdRunError::Unmasked { rip, mxcsr }` to report the unsupported guest
profile; `Emulation(err)` carries an ordinary engine failure. Loadable MXCSR
bits are not a promise to deliver unmasked exceptions. The check refuses *any*
next instruction, rather than guessing which instruction would fault. If a guest
loads a new MXCSR in its last allowed slot, the completed run reports its normal
bound; the next checked admission sees the new controls. The ordinary start,
step and resume APIs are unchanged. For this guarantee use observational hooks;
host hooks that alter state inside an instruction are outside the contract.

**Selecting a bound for an engine run.** A nonzero `count` limits instruction
admissions in **one** `emu_start[_with_hooks]` call, not completed work.
A skipped instruction or a handled decode failure spends one slot. An
instruction admitted in the last slot can still return a fault. On exhaustion
the engine returns `Ok(())` without calling the next pre-code hook or fetching
the next instruction; that return is not proof that the requested address was
reached. Zero disables the count bound.

When the distinction matters, use `engine.emu_start_with_reason(begin, until,
timeout, count, &mut hooks)`. It returns `Result<RunStop>`: `Until`,
`InstructionLimit`, `Timeout`, or `Stopped` (e.g. a hook requested a pause).
Only the first means the address check actually fired. A last-slot fault
remains an error. At the same pre-fetch check the order is address, deadline,
then count; a hook stop already in flight need not reach that check. Read RIP
and registers from the engine after the call. This does not implement a
persistent work budget or impose a deadline on arbitrary host callbacks.

A whole `REP` uses one slot. To cap element attempts across calls, keep an
allowance in the same hook object and check it in `on_rep_iteration` **before**
each element: stop at zero, otherwise debit one and continue. This counts
attempts, not successful writes, and does not bound other instructions or host
callbacks. A cooperative pause leaves RIP at the repeat and RCX at the remaining
count. Restart with the saved RIP, a fresh instruction bound and the same hook;
restarting alone does not replenish the caller's allowance.
`emu_resume_with_hooks` instead resumes **without** the prior count, deadline or
address stop. See the executable cases in
[`execution_count_test.rs`](../remu64/tests/execution_count_test.rs).

**What a fault leaves behind, when the faulting instruction is a repeated
string one (wave 6 task H2-R, 2026-09-22).** `REP`/`REPE`/`REPNE` on
`MOVS`/`STOS`/`LODS`/`SCAS`/`CMPS` is **restartable**, and after an `Err` the
engine now leaves exactly the state this host's `CONTEXT` carries at the same
fault: the count register holds the iterations **still to do**, `RSI`/`RDI`
name the element that faulted, `RAX` holds the last element `LODS` actually
loaded, `RIP` is **on the instruction** (so re-executing it finishes the job),
and `SCAS`/`CMPS` leave the flags the instruction *started* with rather than
the last completed comparison's. Re-running the instruction after mapping the
page is therefore correct, and it is what an `on_mem_fault` hook answering
`FaultOutcome::Handled` already does in-flight.

**One more register half, at address size 32 (wave 6 task H2R2,
2026-09-23).** A repeated string instruction whose address size is 32 — a
`0x67` form in 64-bit mode, or any of them in `Mode32` — writes its 32-bit
registers back **before its first access**, and a 32-bit write zero-extends.
So a `REP` that faults on its **first** element, or that runs no element at
all because its count was already zero, still leaves `ECX` zero-extended into
`RCX` on every form, and `MOVS` and `STOS` still leave their pointers
zero-extended (`LODS`, `SCAS` and `CMPS` leave theirs alone, which is this
host's answer and not a rule about which registers a form reads). The engine
used to leave bits 63:32 of those registers at whatever they held on entry.
Measured against this host's own `CONTEXT`, like the rest of this paragraph;
`semver-checks` cannot see it, and no baseline move or `breaking:` line is
owed. It is not observable by a 32-bit guest — the halves are above its
address space — so nothing on any `rdex` path changes; a **direct** `Engine`
consumer that seeded a 64-bit value into `RCX`/`RSI`/`RDI` and then ran a
`0x67` `REP` will now see those halves cleared where it used to see them
survive a first-iteration fault.

Two consequences for a **direct** `Engine` consumer, neither of which
`semver-checks` can see. First, `RIP` after an `Err` is now
instruction-dependent: on the faulting instruction for a repeated string form,
past it for an ordinary scalar `MOV` store whose data fault the hook declined.
This is distinct from host-budget exhaustion. If the client repairs the
mapping **after the run has returned** and wants the store to happen, it must
retry this known non-committing instruction at its saved `on_code` address.
Starting at post-error RIP can return `Ok(())` without writing a byte when
that RIP already equals the stop address. A hook that repairs the mapping
and returns `Handled` instead lets the engine retry inside the same call.
See the standalone SDK's `cow_payload` test
`an_external_client_can_retry_a_declined_scalar_store`. This is not a rule
to blindly replay arbitrary instructions or substitute a data fault address
for a code address. Code that wants "the instruction that faulted" should use the
last `on_code` address, which is what `rdex` has always done
(`rdex/src/winapi/exceptions.rs:2424`), and which is why nothing in `rdex`
changed. Second, a guest store that runs off the end of a mapping now commits
**none** of itself — a four-byte store two bytes below a guard page leaves
those two bytes alone, as the hardware does — so a fault hook that reads the
destination sees what a processor would have left there. `write_code`, the
host's own door, keeps its documented non-atomic behaviour.

**Far transfers and the code width (wave 6 task FAR, 2026-09-22 — step 1 of
2).** A far `JMP`, far `CALL` or `RETF` (every operand size) now runs only if
the engine's code-segment model names the target segment at the engine's own
width, or names nothing for it and it is the segment already in CS; otherwise
it stops with `EmulatorError::FarTransferChangesCodeWidth(Box<FarTransferDetail>)`
— `address`, `instruction`, `from_selector`, `to_selector`, `target`,
`from_width`, `to_width`, boxed since wave 6 task ERRSIZE (see the table above;
they were inline fields of the variant when this paragraph was written) — before
pushing, popping or loading anything. `to_width: Some(_)` is a real switch (e.g.
WOW64 `jmp 0x33:…` from 32-bit code, "Heaven's Gate") — **switching the code
width is not implemented yet**; `None` is a segment nobody named. Before this,
every such transfer recorded the selector and went on decoding in the old
width: a silently wrong answer. In `Mode32`/`Mode64` the RPL is handled as the
SDM says: segments compare without it (`jmp 0x20:…` from `0x23` runs and loads
`0x23`, since `CS(RPL) <- CPL`); a `RETF` to an RPL below the CPL is
`FaultsInUserMode` (#GP); a `RETF` to an outer, less privileged level is
refused as `EmulatorError::FarReturnToOuterPrivilege` (it would also pop
`SS:ESP`; privilege levels are not modelled). `IRET*` was already refused
(`FaultsInUserMode`) and loads nothing.
- New: `Engine::set_code_segment_width(selector, EngineMode)` and
  `Engine::code_segment_width(selector) -> Option<EngineMode>` (RPL ignored in
  `Mode32`/`Mode64`, exact in `Mode16`). The model is empty by default.
  `rdex::VMContext::new` registers the WOW64 pair `0x23 → Mode32`,
  `0x33 → Mode64` on every engine it builds, and a 32-bit context now starts on
  CS `0x23` (it was the engine default `0x10`), so nothing is needed on that
  path.
- **breaking** (remu64): `EmulatorError` gains two variants and is not
  `#[non_exhaustive]` — an exhaustive `match` on it must add two arms. VectRE
  has none (grep 2026-09-22). And an `Engine` you build yourself that
  far-jumps to an invented selector now needs that selector named with
  `set_code_segment_width(sel, engine.mode())`, or gets the refusal.
- Step 2 — executing the switch, with a host oracle — is queued with H2.

**Reproducing the Unicorn state comparison.** Run
`cargo test -p remu64 --test unicorn_state_fixtures`. This uses only the public
engine API and the [four pinned inputs and expected states](../remu64/tests/fixtures/unicorn-2.1.4-state.tsv).
The reference is a prior Unicorn 2.1.4 AMD64 run (original fixture SHA-256
`43224646e0e597ae6df14bac5a5eec34f7449b369241bdd5419fce445d7746c9`).
For scalar multiply, a bounded loop, a store/load and a backward repeated copy,
require a successful return at the exact end, all 16 GPRs, the declared RFLAGS
bits, and both entire 4 KiB pages. Other flag bits are not a comparison
criterion. These are functional checks, not host CPU oracles, workload coverage
claims, or speed measurements: the captured peer DLL uses the debug CRT.

**Machine-readable pre-timing check.** Run `python -B remu64/tests/peer_receipt/check.py`
from a checkout with the standalone consumer's stable dependencies cached.
It authenticates the archived input and output bytes by their pinned SHA-256,
checks that the checked-in scalar table describes the same initial state and
observed final state, then runs the current standalone Rust consumer offline.
For each of the eight SIMD rows it also checks the reported opcode, operands,
incoming MXCSR, both XMM registers, outgoing MXCSR and RIP against the
[native-checked Remu64 states](../remu64/tests/peer_receipt/simd-state.tsv).
A missing, repeated or changed field fails the audit. These are not Unicorn
observations.
It outputs one JSON report. Audit success (exit 0) does **not** admit a timing
row. Use `--require-timing-row ID` for that decision: exit 2 means the row
is not admitted; exit 1 means no valid audit. This archived-profile report
excludes all twelve rows: four are functional-only debug CRT observations, and
that archive contains no SIMD observations. For the separately measured release
wheel see [the SSE2 comparison](#scalar-sse2-api-state-versus-guest-visible-mxcsr-windows-x64).
The offline replay does not load Unicorn.

**Before comparing benchmark times**, validate the actual workload generators:
`cargo test -p remu64 --test bench_shape_contract` checks the jump, page and
counter boundaries; `cargo run -p remu64 --example verify_bench_shapes` checks
two consecutive full passes of each engine workload, without a timer. The
`ratios` profile uses 3,000,000 instruction slots per pass. Criterion uses
100,000 for the hot and straight loops and 1,000,000 for the cold line.
A jump costs one slot. Each pass starts at 0x1000 with the same engine, not
with reset registers or a newly allocated cache. The cold line visits each
address once **within** a pass and revisits those addresses on subsequent
passes. All GPRs, flags, terminal RIP, code and padding are checked.
The example emits one JSON object per checked pass. These sizes pin the
profiles at commit `27a7e052`; revalidate their counts when the harness changes.
This is a remu64 correctness check; it is not an observed Unicorn result.
Decode, fetch, buffer-building and permission microbenchmarks do not execute a
guest program and are not peer instruction-throughput rows.

**Portable untimed replay.** Export the six actual engine input images and their
observed states (two starts each), with no Criterion sampling or ratios timer.
Use PowerShell 7.4 or later for the native stdout redirection below. The peer
receipt identifies the **exact bytes** of this file: a text pipeline can
change line endings without changing any register value. Transfer the file
as-is; do not reserialize it on the comparison machine.

```powershell
cargo +stable run --offline --locked --release -p remu64 --example verify_bench_shapes -- --replay-jsonl > shapes.jsonl
if ($LASTEXITCODE) { throw "discard incomplete Remu64 reference" }
python -B remu64/tests/peer_receipt/shapes.py shapes.jsonl --images guest-pages
python -B remu64/tests/peer_receipt/test_shapes.py shapes.jsonl
```

The checker validates all six rows before writing a **new** directory, checks
four independently pinned payload digests, and reports a SHA-256 for each
page-padded image. For a peer replay use a fresh x86-64 engine per row, map
only the indicated pages at 0x1000 with RWX permissions, and initialize all
16 GPRs, RIP and RFLAGS as listed. Start at `begin` twice on the **same**
engine with the specified count, zero end and zero timeout. Do not reset the
registers, flags or memory between passes. Compare all GPRs in `gpr_order`,
RIP and RFLAGS and require every mapped byte (including padding) unchanged
after each pass. No guest outside these arithmetic fixtures is needed. This
receipt alone is not a Unicorn observation and cannot admit timing.

**Untimed peer check.** On a host with an independently approved Unicorn 2.1.4
Python wheel, set `$core` to the approved SHA-256 of its packaged native library
(not a value copied from the observation). Use a trusted Python environment;
the collector neither installs packages nor accepts guest bytes or a library
path from the peer report. Only the validated six arithmetic shapes can run.

```powershell
python -B remu64/tests/peer_receipt/collect_unicorn_shapes.py shapes.jsonl --core-sha256 $core > peer.json
if ($LASTEXITCODE) { throw "peer not accepted; keep diagnostic output, do not time" }
python -B remu64/tests/peer_receipt/peer_shapes.py shapes.jsonl peer.json --core-sha256 $core
if ($LASTEXITCODE) { throw "shape comparison failed" }
```

The second command is offline: it does not import Unicorn. It checks the exact
reference file and collector, core identity, mapped ranges/rights and every
mapped byte (by SHA-256), initial state, both starts and both complete register
states. Use the same collector revision and check out source files with
unchanged bytes when moving a receipt. A successful check establishes
functional agreement for **those six workloads only**, not speed, faithful
timing, or proof of origin for an untrusted receipt. Missing software, a
different core or a mismatch does not count as a peer observation. The
portable scripted controls in `test_shapes.py` do not count as one either.


**Observed Windows x64 result (functional, not timed).** On engine
`d807497c16923bfe66740cba96fe6467a6bca50b`, Unicorn 2.1.4 matched both
consecutive starts for all six fixed arithmetic workloads (12/12). The check
covers RIP, all 16 GPRs, RFLAGS, the mapped region and its permissions, and
every mapped byte including padding. It does not cover SIMD, data hooks or
compiler-generated workloads and does not authorize a speed ratio.

The [Remu64 replay](evidence/unicorn-2.1.4-win64/shapes.jsonl) and
[actual Unicorn observation](evidence/unicorn-2.1.4-win64/peer.json) can
be compared offline, without installing or executing Unicorn:

```powershell
$e = 'docs/evidence/unicorn-2.1.4-win64'
$core = '010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1'
python -B remu64/tests/peer_receipt/peer_shapes.py "$e/shapes.jsonl" "$e/peer.json" --core-sha256 $core
```

SHA-256 of the Windows x64 wheel: `d7107500c64ce5c168fbff6bef9485b5db1350050036f4cea568650cf8bdbdf5`.
Expected `peer_receipt_sha256`: `9695ad5d5986fc6f71190aa9f3b41888d0e255f66f6ed5671c3c7e979fee3434`.
The original output uses CRLF. Do not rewrite either input before checking it.

**Memory and data hooks, without timing.** Run
`cargo +stable run --offline --locked --manifest-path examples/remu64-downstream/Cargo.toml --example memory_hooks`.
The public client transforms 32 unaligned dwords in a bounded 256-instruction
load/add/store loop. It checks all mapped bytes (including untouched padding),
all GPRs, flags and final RIP. The same guest runs on owned and copy-on-write
memory with observation disabled, enabled, or switched after the first store.
The switch is a count-limited stop and a fresh start at the reported RIP, not
mid-instruction replacement of a callback. Each of the eight JSONL rows records
the final GPRs (RAX,RBX,RCX,RDX,RSI,RDI,RBP,RSP,R8..R15), RIP, flags and the
32 destination words read back after execution, the split RIP (or null), and
the actual ordered `[phase,address,width,value]` events. Values are little-endian
dwords; a read attempt has no value. A write event is intent; the fixture also
checks the committed destination. This is local equivalence, not a measurement
of hook overhead or a Unicorn result.



### 1.6 Opening a dumper folder (`rdex::dump_folder::DumpFolder`; task ARCH-AUDIT-2a2, 2026-10-19, facts version 24, published)

A vex0r folder — manifest v1, or v2 as vex0r 0.1.0 writes it, or your
passport dialect — is the process snapshot's third
producer: `DumpFolder::load(path, &ro)?` (the folder, or either manifest),
then `.into_snapshot(&files)?`, an owned `ProcessSnapshot` (`'static`) with
every byte's `Origin`. It replaces your RGN plan.

**What you do (the migration):**

| today (VectRE) | after 2a2 |
|---|---|
| `snapshot::open(folder)` + `SnapshotMemory` windows | `let snap = DumpFolder::load(path, &ro)?.into_snapshot(&files)?;` |
| `SnapshotInfo` (passport UI) | `snap.folder_passport()`: dumper, process, modules (`analysis_file`, `analysis_edits`, `appendix`, `in_snapshot`), skipped modules, regions (`kind`, `holes`, `mapped`) |
| RGN codes | `snap.diagnostics()` with `PE0280`..`PE0289` (the table below maps every RGN) |
| imports of a dumped module from the mapped `.idata2` | `PeImage::load(passport.modules[i].analysis_file)` (the dumper's rebuild, as a file), or the snapshot's module through `memory(IMAGE)` with the import directory visibly `ProducerEdit` |
| `snapshot_identity(path)` | `snap.key(&ro)?` (selects the version this capture needs); `snap.key_with(SnapshotKeyVersion::V1, &ro)?` is your 182338d7 key, byte for byte (pinned on all 21 corpus folders), for your migrate-on-miss |
| `RGN0038` mapped-executable policy | yours, over `snap.regions()` (`kind = Mapped`) and `passport.regions[i].kind` |
| one bitness per image (`bits()` = 32 for a WoW64 folder) | `snap.worlds()`. For `Wow64Both` decode each module by `module.world` (ntdll64, `wow64*.dll`, `wow64cpu.dll` are x64 code); show addresses by `address_width()`; `snap.memory_in(TebWidth::Bits32, set)` and `modules_in(Bits32)` are the old 32-bit view; look a module up by base, not by name (two `ntdll.dll`) |
| the PEB for heaps (2b) | `snap.environment_blocks().bits32` (the guest's) and `.bits64` (the host's), each proven by its TEB |
| a 64-bit writer's WoW64 minidump | unchanged answers, plus `worlds() == Wow64Both` and `module.world` |
| your reader of `dump_manifest.json` / `regions_manifest.json` | **rdex reads the folder and its passport** (the owner, 2026-10-19): you pass a path, never parsed manifests; the passport UI is yours, over `snap.folder_passport()`; `ProcessSnapshot::from_parts` is the passport-free door for any producer (why one reader: `rdex::dump_folder`'s module doc, "Who reads the passport") |

**What the snapshot serves.** A v2 module maps its *captured* file
(`capture_file`), `[0, min(size, file length))` minus its `capture_holes`, by
the memory map's committed rows and their own protections; the analysis file
is a path, its tail past `size` the producer's appendix
(`SnapshotModule::producer_appendix`), never in the address space. A v1
module maps its file to the original `SizeOfImage`: `SizeOfImage` (the
`.idata2` RVA) and `NumberOfSections` (one fewer) are `Origin::Restored` (in
`IMAGE_STATIC` and `IMAGE`, never `CURRENT`), held to this host's disk files
on 1,217 corpus modules; `ImageBase` of a fixed-base module, `CheckSum`, the
import, IAT, delay and security directories and the raw offsets are
`ProducerEdit` (the v1 edit profile in `dump_folder/v1.rs`). Holes, a short
file's tail and dropped files are `Absent`, never zeros. A v2 row without a
file is served by its origin (`NotCaptured`, `Reserved`, `Free`); v1 has no
map (`Unknown`).

**A module length the manifest gets wrong (task R42, your cross-check of
2026-10-20; a behaviour change at the door, no item and no signature
changed).** When a module entry's declared size (v1 `bytes`, v2
`file_size`) differs from its file's length, the module's own PE header
decides, as the header beats the passport elsewhere (`PE0284`). The witness
is the header's mapped extent: `SizeOfImage` as written, which for a v1 or
passport-dialect module is the restored `SizeOfImage` plus the `.idata2`
appendix. A header gives no extent when its `.idata2` end disagrees with
`SizeOfImage`, or when its `.idata2` is not where the v1 profile restores it
(the one definition of that evidence, shared with the profile).

| the header's extent is | served | `PE0283` |
|---|---|---|
| the file's length | the whole file: the image to `min(size, file)` (v1: the restored `SizeOfImage`), the appendix past it | Note: "the header wins, the whole file is served, and the declared size is the producer's defect", with the file's, the manifest's and the header's numbers |
| the file's length, the file longer than declared, and every byte past the declared size zero | the shorter: a zero tail is taken as not captured, so it stays `Absent`, never zeros | Degraded, the sentence naming the all-zero tail |
| the declared size | the declared size, never more than the file holds; a v1 appendix ends there too | Note when the file is longer (its extra bytes are not served), Degraded when it is shorter (the bytes past its end are `Absent`); both name the file's length |
| neither, or no readable header (not a PE) | the shorter, as before | Degraded, as before |

A region or capture segment never consults a header. A region file that
lies inside a module's newly served bytes is cut by them, the module's
bytes kept (`PE0285` Degraded, as for any region over a module); cut whole,
it is no longer a `V2` key member, so such a folder's key changes (a safe
miss). A passport-dialect module's `size` stays the manifest's: the header
decides the file's length only, and a `size` that differs from the header's
restored `SizeOfImage` is a `PE0284` note. On the local corpus
this serves the module your cross-check named whole in both of its folders,
its exports readable (none were); the figures are in the task's local
report, not here (no capture-derived data is tracked). Two other module
findings of the corpus become Notes with the bytes they served unchanged.
What changes for you: the bytes and the `PE0283` severity and sentence of
such a module. The `V2` key does not: its member for a module file is the
whole file (v1) or the manifest's size (v2), and the membership rule,
"every file that holds a byte of the memory", is unchanged (its pins hold on
every corpus folder). So for such a folder **the same `V2` key now serves
different bytes**, and a cache keyed on the `V2` key alone returns pre-R42
results. `PRODUCER_DIGEST`, the part of your epoch that names the code,
is what moves (as it does for any source change). `FACTS_VERSION` does not
move: §6 moves it on facade membership or a declared break, and R42 adds or
removes no item and changes no signature.

**Two declared contract changes (not visible to semver):**

- **"x86 means `Bits32`" now holds unless `worlds() == Wow64Both`.**
  `address_width()` is `Bits32` for a native x86 process or a WoW64
  guest-only view, `Bits64` for a 64-bit process and for a WoW64 snapshot
  that holds both worlds. A folder's ntdll64 is a 64-bit PE in an `X86`
  snapshot: read `module.world`. No snapshot of the minidump producer changed
  its answer. Pinned by `snapshot_worlds_test` and the wow64 oracle's
  `each_views_snapshot_says_which_worlds_it_holds_and_answers_as_before`.
- **`from_parts` accepts `X86` + `Bits64` for parts that say
  `.worlds(Wow64Both)`** (before: `ArchitectureAndWidthDisagree`). Parts that
  say no worlds meet the old check unchanged; a guest-only one must be `X86`
  + `Bits32` (`WorldsDisagree` otherwise).

**The RGN → PE table.** Counts are the corpus's (21 folders), VectRE's
recording against ours, from `rdex/tests/dump_folder_parity.rs`, which is red
on any count the table calls equal and is not:

| RGN | VectRE's rule | verdict | ours |
|---|---|---|---|
| 0001 | no manifest | kept, and the published sibling or the `.tmp` named | `PE0280 NoManifest` |
| 0002 | not JSON, too large | kept, with line and column | `PE0280 ManifestTooLarge / ManifestSyntax / ManifestShape / DuplicateKey` |
| 0003 | no schema; above 2 read as 2 | changed: above 2 refuses | `PE0280 SchemaMissing / SchemaUnsupported` |
| 0004 | bitness unknown | kept, no header guess; the kernel captures you refuse as 0004 are `PE0281` | `PE0280 BitnessUnknown`, `PE0281 KernelCapture` |
| 0005 | nothing mapped | refined in FACTS 30 | `PE0280 NothingCaptured` only with no declared usable source; `UnsupportedCapture` names a minidump artifact without ranges, a file-layout-only folder, a module file whose role is not captured, schema-1 Memory64, declared sources yielding no usable pieces (including missing files), unsupported `capture.context_arch` (ordinary folders too), or incompatible address width |
| 0010 | path leaves the folder | kept, stricter (streams, devices, a junction or link out) | `PE0282` (equal on the corpus) |
| 0011 | file missing | kept | `PE0282` (equal: 1) |
| 0012 | length differs from size | changed for a module file (task R42): its PE header decides ("A module length the manifest gets wrong", above); a region or segment, and a module whose header agrees with neither number, keep "the shorter governs, the rest Absent" | `PE0283`, Note or Degraded (equal: 4, all four module findings of the corpus now Notes, the file governing) |
| 0013 | not a PE: module skipped | changed for v2: listed and mapped, identity from the manifest; v1 kept | `PE0284` |
| 0014 | manifest base differs from the header | replaced: normal for a fixed-base module (9 per folder of one v2 sample); ours checks the `MEM_IMAGE` row at the base | `PE0284` (0) |
| 0015 | not an address | kept | `PE0284` |
| 0016 | past the address space | changed: the 64-bit world of a WoW64 v2 folder is in the snapshot (O6); v1 equal | `PE0284` (v1 equal: 4; v2 0 of 49) |
| 0017 | module skipped by the dumper | kept as a note; v1 equal; v2: your count includes the `partial` modules, which ours maps | `PE0287` |
| 0018 | listed, not written | dropped as a finding: served by origin; ours counts the committed rows by `skip_reason` | `PE0287` |
| 0019 | regions manifest missing | kept, Degraded | `PE0282` |
| 0020 | module into the next base: cut | replaced: the appendix is off the space, so only original extents can overlap (the later by base, then name, dropped: never the manifest's order, A5) | `PE0285` |
| 0021 | region over a module: module wins | replaced: no appendix in the space, so a region under one is served (one region file of the largest v1 sample) | `PE0285` (0) |
| 0022 | regions overlap: the later cut | changed: v1 kept; v2 rows overlapping refuse | `PE0285`, `PE0280 RegionsOverlap` |
| 0023 | unknown protection read as R | kept, argued (R is the floor the capture proves); v2's raw `protect` decides, so `NONE` (0x01) is known | `PE0284` Note (v1 equal: 2) |
| 0024 | non-resident bytes served | changed: the region is dropped | `PE0282` (equal: 254) |
| 0025 | hole past its region ignored | changed: clipped, an overflowing hole drops the file | `PE0284` |
| 0026 | module bitness differs | replaced: `SnapshotModule::world` is a fact; a manifest bitness against the header's Machine is the finding (the header wins) | `PE0284` |
| 0027 | `dump_status` not ok | kept | `PE0287` Note (equal) |
| 0028 | not suspended | kept, Degraded | `PE0287` Degraded |
| 0029 | `layout: file` skipped | kept: listed with no bytes | `PE0282` |
| 0030–0037 | one region file opened alone (RGN-3) | yours (out of 2a2); `from_parts` with one `Piece` covers it | — |
| 0038 | mapped executable is not code | dropped from rdex: an analysis policy | — |

New in rdex, no RGN: `PE0286` (the producer's edits per folder), `PE0288`
(a manifest field neither read nor ignored by name; the corpus is at 0),
`PE0289` (a file whose SHA-256 differs from the manifest's: in
`SnapshotKey::mismatches` only, each `KeyMismatch::code()`; never in
`snap.diagnostics()`, because the key is computed after the snapshot).

**The region kind (your A1).** `FolderRegion::kind`: the v2 row's `type`
first (`image` → `Image`, `mapped` → `Mapped`, `private` → `Private`, any
other value → `Other(<raw>)` with a `PE0284` note), else the v1 category
hint `MappedSection` → `Mapped`; `None` when neither says.

**Unknown dialects degrade, never crash (your A3):**

| case | outcome |
|---|---|
| an unknown manifest field | loaded; one `PE0288` note, per path with a count (the census cap is 0 on the corpus) |
| an unknown v2 region `type` | loaded; `FolderRegionKind::Other(raw)`, `SnapshotRegion::kind` `None`, a `PE0284` note |
| `layout: "file"` | loaded; the module listed with no bytes, `PE0282` |
| the passport dialect (no file role) | loaded, `FolderDialect::V2Passport`: `file` mapped as the producer's, `header_changes` as declared `ProducerEdit`s, the tail past `size` the appendix; a row without a `state` is no map row and its file is used |
| `process_suspended: false` | loaded; `PE0287` Degraded |
| `release_state` other than `confirmed` | refused, `PE0280 NotReleased { state }` |

The fuzz target `dump_folder_manifest` (rdex/fuzz) holds the reader to no
panic, and to its oracle's memory and CPU bounds, linear in the input, on
the inputs it ran (64 KiB at most). Past that, `load`'s time is measured,
not proven: `dump_folder_scaling.rs` (in the gate, under the host lock)
loads two shapes at n and 2n, declared counts over an empty folder and
overlapping region rows over present files, and holds least(2n) /
least(n) of the thread's CPU to 3 at most (1.84 and 2.04 measured on
2026-10-20; quadratic work reads 4). A shape it does not build is not
covered by it.

**The key's versions (your A3, A4).** `SnapshotKeyVersion` is
`#[non_exhaustive]`: `V1` is your 182338d7 formula and membership (prefix
`vectre dump folder key v1\n`; the modules your plan maps, the regions it
maps a byte of). Call `key()` for the version this capture needs. `V2` has prefix `vectre dump folder key v2\n`, the
files that hold a byte of the snapshot's memory (the capture segments, the
64-bit world above 4 GiB, a v1 region under a module's appendix, the `partial` v2
modules included; the v1 non-resident regions excluded). A future change of
membership adds a version; a version never changes. A folder your plan
would not open (`RGN0004`, `RGN0005`) has no V1 key:
`key_with(V1)` answers `KeyRefusal::NoLegacyKey { rgn }`, and its V2 key
is unaffected. Both sort by `(base,
size, path)` and hash whole files, so neither depends on a listing order of
the members or on a timestamp (A5). Which file serves a byte, and so which
files are `V2` members, does not depend on the manifest's order either:
modules are taken by `(base, name, file, size)`; region files and capture
segments, from every row together, by `(base, file name)`, and of two over
one byte the earlier in that order keeps it (`PE0285`). A tie that order
cannot decide is refused by code, never picked by the listing: rows (or
segments) mapping one file at one base with different protections map
none of it (`PE0285`, v1 and v2, both orders tested). `V1`'s membership is your plan's, replayed
as it is: at an equal base it keeps the first one listed, as your plan
does, so a `V1` key can depend on the listing order where your plan's
does.


**FACTS 30 Memory64 consumer contract (DUMP-FOLDER-M64).** Use `key()`;
it selects the version the capture needs. A stored V2 key remains valid
for an ordinary folder. Do not force V3 globally: even an ordinary folder
has a different V3 prefix and an empty placement count. Newly supported
Memory64-only folders have no stored legacy project: V1 answers
`NoLegacyKey`, so no migrate-on-miss applies there.

A hybrid folder containing module files and contributing Memory64 ranges
now selects V3 too. Its stored V2 key misses because its captured bytes
changed; the existing V1-only migrate-on-miss does not recover that V2 key.

Containers must be listed artifacts of role `minidump`, held to release,
generation and computed digest checks when declared. Every `sha256` string
in every folder, ordinary folders included, is capped at 64 bytes; longer
spellings (including a `sha256:` prefix plus 64 hex digits) refuse the
folder with `ManifestShape`. Schema-2 `capture.context_arch` is checked
on ordinary folders too: unsupported values, including `arm64`, `X64`,
or `x86` for a 64-bit process, refuse `UnsupportedCapture`.

Container `artifacts[].file_size` and actual length use the shorter value
for range bounds. A disagreement gives `PE0283`; a range beyond that
bound refuses `ManifestShape`.

Only one canonical filename spelling per Memory64 container in
`memory64_ranges[].file` is accepted; a second spelling there refuses
`ManifestShape` before hashing. Ordinary region, segment and module files
are not checked this way: in a hybrid folder, those fields can still spell
the same container differently. Each contributing spelling is another key
member and another whole-file read, up to the row cap (262,144 for regions).
Hard links also remain distinct names. Both can multiply mappings and split
otherwise equivalent captures into different keys; neither can hide changed
captured bytes or placement.

Region non-resident bytes, unknown
state, row holes and module capture holes exclude container bytes too;
where a map is declared, bytes under no valid state-bearing row are
excluded with a finding. Holes on malformed entries remain exclusions;
unlocatable exclusions conservatively drop all container bytes. A non-resident
row of unknown size drops bytes from its known base to the address-space end,
including later valid rows. A hole clipped to an entry excludes only its part
inside that entry; its overrun can remain readable under a neighbouring row.
A present `regions` array declares the map even when empty; an absent
map retains the no-map READ floor with a Degraded `PE0284` finding naming
the missing map. Range and module holes still apply without a map.
As on the ordinary file path, malformed `non_resident_bytes` values read as
zero. Segment holes apply to their segment files, not to container bytes.
Text protection uses the ordinary region rule. Captured module files
precede containers, which precede region files. A producer `skipped`
module served from a container keeps its status and gains a PE0287 note.

The folder view retains both WoW64 worlds at Bits64 when captured, and
all declared modules; the minidump loader can select GuestOnly/Bits32 or
the native X64 context view. Folders exclude declared filler holes. They
also keep the existing READ floor (`rights | READ`), so a folder may read
a captured range that `of_minidump` denies by its recorded protection;
this difference is intentional, and tested on synthetic no-access pages.

**Independent recordings:** the two ordinary `opens-unrecorded` folders
can be recorded with VectRE's 182338d7 checkout. Its plan refuses all
three `memory64-unrecorded` folders (file-null modules, then RGN0005).
Those three have independent byte/offset/hole checks against Memory64List,
not legacy plan/key parity. They require a successor independent recording
plan or an explicit stays-unrecorded decision. Do not make their records
from rdex replay. The taxonomy pins these populations separately at 2 + 3.

**The 32-bit view (your amendment 4, WoW64).** On every WoW64 folder of the corpus, every
byte both plans map below 4 GiB reads through `memory_in(Bits32, CURRENT)`
as your file holds it at your offset (9.8 GB compared), `memory_in(Bits32,
set)` has `memory(set)`'s stretches over `[0, 4 GiB)` and is `Absent` from
4 GiB to the top for `CURRENT`, `IMAGE_STATIC` and `IMAGE`, and
`modules_in(Bits32)` holds every module you map that is not a 64-bit PE,
and no other module except the `partial` ones you skip and any module
without a captured file, which you drop (`dump_folder_parity.rs`).

**Open, not changed here: ticket WOW64CPU-REDIRECT.** A 32-bit writer's
minidump lists `wow64cpu.dll`, a 64-bit PE, and the guest-only search rule
redirects it to a `SysWOW64` that has no such file, so it gets no file
(`NoFile`). Fixing it changes an existing answer, so it is the owner's to
schedule (O9).

### 1.7 Probing one function (`rdex::facts`, R21, FACTS 29)

With feature `oracle`, build `ProbeEnvironment::new(process, image)` once per
process/image and thread, then call `probe_function(&mut env, &input)` or
`probe_function_with(&mut env, &input, &options)`. `ProbeInput::new(entry, abi)`
takes Win64 or x86 Cdecl/Stdcall/Fastcall/Thiscall; `.with_args` supplies explicit
arguments. Each run restores the environment snapshot. The environment is
neither Send nor Sync: parallel callers use one environment per thread.
The input/report vocabulary is available without `oracle`; the execution doors
and environment construction require it.

`ProbeReport` carries entry and final register files, stack entry values,
`reg_provenance`, typed `ending`, `steps`, `bytes_written`, `accesses`, completed
instruction write ranges and ordered calls with return/pop provenance. Shim bulk
writes spend budgets but are not part of the instruction-write list. It also
records dispatcher calls and their bounded registration metadata. ScopeFinally
has a termination-handler RVA and no meaningless jump RVA. `callee_pop()` is
`sp_after_minus_entry - pointer_width` only for Returned; a Win64 `ret` yields 0,
an x86 `ret 12` yields 12. A non-return has no callee-pop answer.

Endings are Returned, StoppedAtUnmodelledImport, StoppedAtUnboundSlot,
StackOutOfRange, UnmappedAccess, StepLimit, WorkLimit, FastFail, GuestException,
EnvironmentRefused, ShimRefused, UnsupportedInstruction and EngineStopped.
Budget endings are not a verdict about the function. `ProbeRefusal::Cancelled`
is an error, never a partial report; invalid entry/ABI/argument counts and limits
above their ceilings refuse before execution. Stored source identities stay
internal; public error messages contain no identity prefix.

**Defaults (RQ-7)** and caller-set ceilings:

| Setting | Default | Ceiling |
|---|---:|---:|
| Instructions | 20,000 | 10,000,000 |
| Completed bytes written | 1 MiB | 1 GiB |
| Data accesses (read/write, including each REP element) | 1,048,576 | 1,073,741,824 |
| Write ranges recorded | 4,096 | 1,048,576 |
| Model-call rows recorded | 1,024 | 1,048,576 |

The handler trace has its own cap at the input's max_calls_recorded, independently
counted from model calls. Truncation carries omission counters. Eight sentinel
stack words default (maximum 64); at most 32 argument slots. No explicit arguments
are invented by ProbeInput::new. ScratchPointers is the default: each register or
argument/stack slot has its own zeroed 4 KiB page and unmapped guard page. Plain
sentinels are selectable. Sentinel/poison offsets in the report record relocation
away from mapped guest values. UnmodelledPolicy::Stop defaults; no import-pop or
CRT-helper table is supplied automatically. ContinueUnchecked is explicit and
capped at 16 calls; x86 requires a supplied or independently derived stack pop,
otherwise it stops. Export naming/forwarding has 4 hops and pop decoding 4096
instructions per export. Public limit constants are in the facade.

**Provenance (RQ-10).** Read the per-register provenance and tier methods,
not only its numeric value. Run is Observed Emulation for this input until any
unchecked continuation, after which it is Candidate. ShimReturn is a model
answer and Poisoned a clobber marker; neither has an observation tier.
Placeholder is Candidate. CrtContract keeps the supplied R22 tier, lowered to
Candidate after unchecked continuation. That continuation also lowers the
ending and SP-delta tier. This is evidence about modeled execution, not native
verification of the target function. CRT helper bodies execute by default;
a contract substitutes only for a body that cannot run and has usable ABI
and eligible evidence (R22, §1.4). Refuted helpers are never modelled.

**Small-value floor (R2-5).** Model-return matching uses values from 0x10000
through width_max-0xffff. Common booleans/status values, including their negative
equivalents, are not attributed by value alone. This applies to model returns,
not independently encoded poison. Attribution survives public call-log truncation.

**x86 EDX:EAX (RQ-11), list from API knowledge, NOT MEASURED as a list:**
GetTickCount64, VerSetConditionMask, ntdll _allmul, _alldiv, _aulldiv, _allrem,
_aullrem, _alldvrm, _aulldvrm, _allshl, _allshr, _aullshr. Implemented listed shims
put the high half in EDX and leave it unpoisoned; other x86 shim returns poison
EDX. GetTickCount64 has its own source regression, which does not certify the
whole list against Windows. The `_all*`/`_aull*` names have no shim; deriving their
pop does not implement their arithmetic.

| Code | Meaning |
|---|---|
| PE0336 | Stop at an import without a model |
| PE0337 | Instruction budget reached |
| PE0338 | Continued unchecked with a placeholder |
| PE0339 | Unchecked continuation refused or capped |
| PE0340 | Write list truncated |
| PE0341 | Model-call list truncated |
| PE0342 | CRT helper contract applied |
| PE0343 | Engine stopped without a more specific typed ending |
| PE0344 | Work bound reached |
| PE0345 | Environment cannot model the requested operation |
| PE0346 | CRT helper contract refused |
| PE0347 | Dump IAT slot has no verified name |
| PE0348 | Module metadata unreadable during environment construction |
| PE0349 | Model shim refused an input outside its process model |

**What is measured.** 2026-10-24, `cargo xtask probe-reach`, recorded in `rdex/tests/probe_reach.recorded`. Host comparisons cover native x86/x64 dispatch, contexts,
flags, record edits, termination and landing. The system reach sample runs up to
400 selected FunctionMap starts per image, 21 user images and 7792 runs per column;
four kernel images/1505 starts are reported separately. The stored total floor
33.781314168377826%, per-image baselines and caps are unchanged.

| System setup | Returned / starts | Reach | CRT-contract calls |
|---|---:|---:|---:|
| Scratch -R22 | 2854/7792 | 36.627310% | 0 |
| Scratch +R22 | 2866/7792 | 36.781314% | 38 |
| Plain -R22 | 877/7792 | 11.255133% | 0 |
| Plain +R22 | 879/7792 | 11.280801% | 24 |

Scratch+R22:22/7792 PE0343 (0.282341%, cap 1%); 527 nested endings (6.763347%)
with accepted 63-run outcome review and 696 independent file-registration checks,
0 unaudited/0 wrong. Saved-register comparisons 4991/mismatches 0/unjudged 0;
x86 pop comparisons 762/mismatches 0/unjudged 115. Nested flags are compared to
host-measured protector boundaries; they do not certify all Windows SEH shapes.
Strict reach rejects missing, wrong or excess unaudited registrations, empty
cross-check populations, skipped images and denominator drift. This system
selection is not the consumer's own population.

**Corpus row wording: "rdex FunctionMap population, not comparable".** The
previous 1978-start selection cannot be compared directly with historical 9546
starts/27.3%. For a common denominator, supply the exact-start TSV to
`cargo xtask probe-reach --vectre-corpus <corpus> --starts <starts.tsv>`.
Its header must include `commit=<consumer-commit>` and `count=<row-count>`;
the tab-separated column header must contain `exe`, `rsds_guid`, `age`,
`rva`, `bits`, `local_done`, `reached`, `outcome` (extra columns are accepted).
Each row must have `local_done` equal to 1/true/True, bits 32/64, a unique
(exe, RSDS GUID, age, RVA, bits) identity and a matching declared count.
RVA/age may be decimal or 0x-prefixed hex. All requested
rows stay in the denominator, including refusals, unmatched images and identity
mismatches; no stride replaces the supplied starts. The figures above describe the system selection; the consumer corpus requires
its exact-start TSV for a comparable measurement.

**Folder adapter requirement.** It MUST forward
`ProcessTrait::import_directory_appendix` to the underlying folder process.
The producer appendix is import-read evidence; captured loader targets, own-IAT
stubs and directory names bind only under the recorded agreement rules. Losing
the witness loses the intended loader-name comparison.

## 2. What NOT to do

- Do not re-implement PE/minidump parsing that rdex already exposes (exports,
  delay imports, `.pdata`, thread names, unloaded modules, exception record).
  Each of those has a host oracle behind it; a copy in VectRE has none.
- Do not rely on protections when `protections_are_synthetic()` is true —
  render the guess as a guess.
- Do not treat `Err` from a shim as "unknown API, skip": it is the emulator
  telling you the guest asked for something it cannot answer honestly.
- Do not use `Rc` memories in new code (the `Rc` impls remain only for two
  remu64 tests); `VmMemory` / `Arc` is the lane.
- Do not quote coverage numbers from any document, including this one — take
  them from the census commands at the top.

## 3. What §0's `Arc` change lets VectRE do (the reason it was made)

`Engine<CowMemory<VmMemory>>` is `Send + Sync` (compile-time pinned: `remu64/src/engine.rs`
pins `Engine<OwnedMemory>`; the `CowMemory<VmMemory>` instantiation is pinned in
`rdex/tests/vm_memory_send_test.rs`). So:

- a `MinidumpMemory` over the mmap can be a salsa input (`Arc<..>`), shared by
  queries, without copying the dump's ranges into `Vec<u8>`;
- an `Engine` over it can run on a worker thread / inside `vect-mcp`'s tokio
  runtime; the UI thread never blocks on emulation;
- the region hint in every backing is an atomic one-slot key (no `RefCell`), so
  read-sharing across threads is safe by construction.

Migration in `vect-image/src/minidump.rs`: keep `DumpImage` for the parts that
need owned bytes; for emulation, hand the `Arc<MmapMinidump>`-backed
`MinidumpMemory` (via `loader.create_memory()` — `ProcessTrait`; it returns a
`'static` `VmMemory` that keeps the mmap alive) to `CowMemory::new(..)` and to
the engine.

## 4. Where the next capabilities will appear (do not wait on them, but do not duplicate them)

Wave 4 (`docs/superpowers/plans/2026-09-18-hardening-wave-4.md`) is closed — everything
it listed is in §1 above. Of the wave-5 plan
(`docs/superpowers/plans/2026-09-18-hardening-wave-5.md`), **the unwinder, the unwind shims and the
exception dispatcher are in §1 now** (T1–T3: `RtlVirtualUnwind` compared with the
host on a synthetic stack; `RtlUnwindEx`/`RtlCaptureContext`/`RtlRestoreContext`;
VEH, `__C_specific_handler` scope tables, `RaiseException`, the unhandled-exception
filter, with the host dispatching the same hand-assembled bytes via
`RtlAddFunctionTable`), **and so is the 32-bit `FS:[0]` SEH chain** (T6: the
x86 dispatcher walks the chain with bounds, cycle and depth refusals, `RtlUnwind`
is a shim, and an i686 child process runs the same bytes under real Windows for
every compared case — §1.3 says what the host answered). `census.recorded` is the
README's number authority (T5). What the queue still carries: a night mutation
sweep of the engine's cheap half. **C++ exceptions, since 2026-12-04 (`aa8465c9`):** a
program with the C runtime inside it, run by `rdex::emulate`, handles C and C++ exceptions
with its own copies of the runtime's handlers; `_CxxThrowException` as an rdex shim is
still refused by name. Not there and not queued: collided/nested unwinds across a
handler's own frames, x86 `RtlCaptureContext`/`RtlRestoreContext` for a 32-bit
caller (the capture is measured by the child's probe; lifting the refusal is a
small follow-up) — each refused by name. If VectRE needs one of these first, say
which — the order is by what a guest asks for.

**Task R22 (CRT helpers by role and behaviour) is in §1.4** ("CRT helpers by role and
behaviour", facts version 28), with its two corrections to what your R22 request assumed:
x64 `__security_check_cookie` changes `rcx` (`rol(K, 16)`), and an x86 alloca probe writes
its own scratch below the stack pointer it was called with. **Task R22b has shipped as FACTS 38**
(`c7ab52c8`): the x86 SEH/EH prolog and epilog helpers (`_SEH_prolog4*`, `_SEH_epilog4*`,
`_EH_prolog3*`, `_EH_epilog3*`), which move the caller's `esp` and `ebp`, are in
`CrtHelpers::frames`; see "x86 exception frames (FACTS 38)" near the end of this document.

## HOST-26300 servicing identities and shim evidence (FACTS 30)

Heap layouts are selected only by the listed ntdll's TimeDateStamp, SizeOfImage
and pointer width. Version resources are diagnostic only. Unknown identities
return UnknownLayout before a structural walk; one world's ntdll never authorizes
the other world. The original tables remain; expanded PDB-derived tables cover
the measured servicing identities. A 32-bit writer that omits the native ntdll
therefore reports an explicit unknown native-world layout, not a borrowed scan.

The UnknownLayout variant gains ntdll_size_of_image (old serde caches default it
to None); the hidden fuzz hook walk_regions also requires timestamp. Controller
ruling3 declares the two public breaks together under section5, in ONE genuine
baseline-move transaction, with one commit-message line for each item:

breaking: rdex::winapi::Frame gains establisher_read; struct-literal callers must supply it and readers must distinguish an untrusted volatile-register establisher.
breaking: dump_heap::HeapRefusalReason::UnknownLayout gains ntdll_size_of_image; exhaustive constructors and matches must include the refused module size.

The two lines are one declaration, not permission for any other major failure.
The composition ALREADY carries one pending hash-changing baseline move:
`28b6c709e7c048886b385871f7d08f6d1872ca1e` (the parent's file) to
`7b5485bb57f66f2ece41f6f3f3b6f00c8a21f4c2` (the real composition parent).
Both current major failures are declared with that SAME move, alongside the
preserved PT-EXTENT-MEMORY declaration, not with a second move or a fictitious
hash. A read-only grep of VectRE crates/ at `0532259044c306427bfd01e96973e8c12a3c66cd`
on 2026-11-08 found no HeapRefusalReason, UnknownLayout, rdex::winapi or
establisher_read use. The composed commit text carries one breaking line per
item. This batch makes no commit: section5 still rejects the uncommitted move
until the controller lands the composition as one change, and actual semver
results remain in the batch report. A comment-only baseline edit is not a move.

The host-quality replay also exposes a conservative function-map limitation,
not a new promise of shared-block recovery: conditional branches retain the
caller's ownership, so an independently called target can be refused InsideBody.
Treating every conditional edge as a tail would violate the existing shared-block
negative controls. Compiler-generated conditional tail wrappers expose that policy
on this host; it is declared, not weakened by a module/RVA exception. The x64
call walk still stops at indirect branches, so a direct call beyond a newly laid
out indirect switch may be unreachable to discovery. Replayed x86 precision/recall,
two new delay-import stubs and the fully named kernelbase/user32 aliases may be
re-pinned after attribution; missing old ntdll and unnamed false-candidate deltas
are not silently converted to new caps.

The replacement PlayReady image is a separate live COUNT witness, not a BND
witness: TimeDateStamp `e51ee70e`, SizeOfImage `6d4000`, PDB
`Windows.Media.Protection.PlayReady.pdb/17C6BF5C7335BC119FE30985135DC5F21`.
Its 12,615 runtime-function records give 11,789 agreements per unwinder, 826
no-body-PC skips, zero disagreements and zero refusals. This build no longer
supplies the compared `f2 e9` epilogue; neither old index 9087 nor candidate 2518
is reused. Its identity is checked before accepting those counts.

Controller ruling3 assigns exactly that missing case to the owned, compiled-at-test-time
`bnd_epilogue.c` fixture: push RBX, allocate 32 bytes, ordinary body PCs, then
restore RSP/RBX and `f2 e9 rel32` to a separate runtime function. The frame-facts
and virtual-unwind host oracles compare independently specified ordinary and
IN-epilogue PCs with `RtlVirtualUnwind`; the fixture does not broaden the live
PlayReady claim. A disposable production-matcher mutation that ignores F2 before
relative epilogue jumps must fail those comparisons on the unchanged native
fixture, and restoration must pass. No Microsoft code bytes are used.

ImportRebuildContext::capture retains descriptor/INT declarations, bound values
and PEB.Ldr entries from the same dump before a destructive analysis overlay.
The context-aware known-IAT rebuild preserves each declared import and separately
reports ShimRedirect for a matching loader ShimDll (Flags bit8) target. Bit11 is
only a notification, not proof. Importer identity, exact slot, unchanged captured
value and matching loader/module extents must all agree. No filename/RVA allowlist,
no unresolved allowance and no disk-import-vector substitution are used. Existing
IAT-only APIs and export-only candidate discovery stay unchanged. An incoming dump
already missing the binding evidence cannot recover a shimmed import's name and
remains unresolved. The retained PeImport stores library and symbol/ordinal, not
the numeric hint. Empty shim_redirects is omitted from serde output.

## 5. Running remu64's own gate from VectRE's side

X86-TABLE-TAIL declares an additive diagnostic only: `rdex::diagnostics::X86_DISPATCH_LABEL_STARTS` (`PE0377`, Degraded), reserved in the x86 discovery code range. It warns of possible accepted case-label starts and changes no discovery decision, counter or fingerprint. The semver baseline and published facts version stay unchanged. This is an open precision defect, not a repaired acceptance rule; the §0 row states its measured scope.

remu64/rdex are path-deps; after bumping the path, run
`cargo test -p remu64 --lib` and one rdex oracle, e.g.
`RDEX_REQUIRE_MINIDUMP_ORACLE=1 cargo test -p rdex --test minidump_host_oracle`
(x86-64 Windows with AVX only — the oracle JITs on the host). The full gate is
`cargo xtask gate` in the remu64 checkout (~11–22 min; it is the pre-push hook).

Since wave 6 task 0 the gate has **six** steps — `preflight`, `fmt`, `clippy`,
`clippy-no-pdb` (now also `--no-default-features --features serde`: no `pdb`,
no `rayon`, no `clap`, `serde` on; and, since task DEPS, `clippy -p remu64
--lib` on remu64's own minimal `iced-x86` features), `test` with every strict
variable, and **`api`** — and
its pass line says `all 6 steps passed`.

Since facts version 30 (published 2026-11-10) every tracked file holding a test is
reached by some gate `cargo test`. `clippy-no-pdb` also runs `cargo test -p rdex --no-default-features
--features serde --example funcpeval` (task GATE-UNRUN-TESTS) and replays
the fuzz findings in the fuzzers' one-thread shape (`--test
fuzz_regressions` under the same features, task ORACLE-CPU). The xtask guard
`every_tracked_test_is_run_by_the_gate` refuses a tracked file holding a
`#[test]` that no gate `cargo test` reaches. A tracked test file moved out
of every gate command is therefore red in `cargo test -p xtask`, not
silently unrun. Since task X86-REVIEW-D-FIXES it also judges each test
item: every `#[test]` in a reached file is evaluated under its own `cfg`,
its enclosing modules' `cfg` and the gates on each `mod`/`include!` on the
way, with each gate command's features, and one no gate command builds is
refused. Outside this source-text reader are attributes produced by macros
and a test gated through `cfg_attr`; tests off on this host only by OS or
architecture are admitted as portability arms, pinned by count.

**The `api` step is the contract this document describes, checked by a tool.**
`cargo semver-checks check-release -p rdex --baseline-rev <hash>` compares
rdex's public API with the commit named in `rdex/semver-baseline.rev` (one
hash, one line; the crates are `publish = false`, so a commit is the baseline
rather than a crates.io release). The **reference** the check runs against is
the later of the file's hash and the last commit in `<baseline>..HEAD` that
modified the file — the last declared move — so a declared break at commit A
does not shield an undeclared one after it. The rule the step enforces:

- **the file is modified in the working tree** → red before the tool runs:
  no commit message vouches for an uncommitted move, and the pre-push hook
  runs against the working tree. Commit the move with the line, then re-run;
- **a commit that moved the file without a line starting `breaking:`** →
  red before the tool runs, naming the commit;
- **no breaking change against the reference** (the tool's `Summary` line
  says `no semver update required`) → green;
- **a breaking change against the file's hash, and HEAD is the last of the
  declared movers** (the way wave 5 task 7 declared `ModuleHit`) → green,
  the break is declared, the movers named;
- **a breaking change against the file's hash and no move at all** → red,
  naming the file and this rule;
- **HEAD is the last declared mover and the working tree differs from it**
  → the working tree is checked against HEAD itself: an uncommitted break on
  top of a declared one is red ("did not move for this one"), because HEAD's
  line declares only HEAD's break (wave 6 task 11 — the first declared break
  under this rule, where an uncommitted break had passed as declared);
- **a breaking change against the last declared move** (HEAD is later than
  it) → red: a second break after a declared one, undeclared — move the file
  again with a `breaking:` line, or keep the API;
- **the tool did not finish** (no `Summary` line — a rev it cannot check out,
  a rustdoc it cannot build, a rustdoc JSON format it does not know) → red
  saying "nothing was measured", never a verdict either way.

Since task R11 (fix round 2) the file holds a **full 40-digit hash** (an
abbreviation is refused: `rdex/facts.recorded` records the hash per
`FACTS_VERSION` and compares by equality, §6), and a commit that edits the
file **without changing the hash it names** (a comment, whitespace) is
refused before the tool runs, naming the commit: a `breaking:` line with no
baseline change declares nothing.
The commit that *creates* the file is not a move (`--diff-filter=M`). Both
`rdex` and `remu64` are checked (VectRE consumes `remu64::{Engine, Register,
Permission, EngineMode, Flags}` and `remu64::memory::*` too). So a change that
must break the API moves `rdex/semver-baseline.rev` in the same commit (to its
parent — a commit cannot name itself; nothing else is needed afterwards: the
step's reference is the later of the file's hash and the last commit that moved
the file, so every commit after a declared break is checked against that break,
and any modification of the file counts as a move and must carry the line)
and says `breaking: <what> — VectRE does not use it (grep on <date>)`
in its message. Anything else keeps the old item and adds the new one beside it
(§1's rule). The step needs `cargo-semver-checks` installed (`cargo install
cargo-semver-checks --locked`; 0.50.0 on 2026-09-19) and the pre-flight refuses
to start the gate without it — the step never skips. The same pre-flight names
Python with `pefile` (`pip install pefile==2024.8.26`): the imphash and
Rich-header legs of `pe_provenance_host_oracle.rs` compare rdex with it under
`RDEX_REQUIRE_PE_PROVENANCE_ORACLE=1`, and a host without it is refused at
`[1/6]` rather than red at step 5 (wave 6 T4, fix round 1). Since task R9
slice T0 it also names the pinned Windows metadata store (`<metadata-store>`,
or `RDEX_WIN32_METADATA`): every file `PINNED` in
`rdex/tests/win32_metadata/mod.rs` lists must be there with its pinned SHA-256
and a `SHA256SUMS` line that agrees. The files are under the Windows SDK
licence; place them by hand from the NuGet package the refusal names beside
each, never with a script. The step's own test
(`the_api_step_reds_on_breaking_changes_in_a_scratch_copy`, in every
`cargo test -p xtask`, about two minutes) injects three breaks into a scratch
copy and watches every branch above go the way this section says — the
undeclared and the declared move, a compatible change after the declared
move, a second undeclared break after it, that break declared by a second
move, and a rev the tool cannot check out.

What VectRE gets from this: every name in §1 that rdex re-types or removes
without a `breaking:` line fails rdex's own push, before VectRE's build does.

## 6. Import from `rdex::facts` (your R11; task R11, 2026-09-24)

**The rule: import rdex items from `rdex::facts`.** It is one module of
`pub use` lines (`rdex/src/facts.rs`), each re-exporting the item from the
module that defines it, so `rdex::facts::PeImage` *is*
`rdex::pe_image::PeImage`: no wrapper, no second signature, nothing that can
drift. The old paths stay; move your imports at your own pace. The facade
compiles in the shape you build (`default-features = false`).

**`rdex::facts::FACTS_VERSION: u32`, now `52`. It tracks membership plus
every declared break,** and nothing else. It goes up by one when an item is
added to or removed from the facade, **and** whenever a declared break moves
`rdex/semver-baseline.rev` (§5), whether the break re-types a facade item or
something elsewhere in rdex or remu64. An additive change outside the facade
leaves it alone. To hear about each of those changes at one line of your
build: `const _: () = assert!(rdex::facts::FACTS_VERSION == 52);`, when pinning
a published FACTS 42 commit.
Consumers choose a commit at or behind `origin/main` or `refs/facts/published`.
`rdex/facts.recorded` says what each version changed: a block
`version N additive <date>` or `version N breaking: <why>`, its
`baseline: <hash>` (the semver baseline it was written against), then one
line per item: `+ <path>` added, `- <path>` removed, `~ <path>` kept but
changed by the block's break. A breaking block that lists no path is a break
outside the facade that you may still want to read about.

**Version 55, 772 items** — version 55 adds `pdb_store::FoundPdb`, the answer of `DiskImageOptions::find_pdb(&PdbInfo)` (task PDB-STORE, asked by VectRE): a module's PDB found at the path the linker recorded (when `recorded_path` is on, as in `searching()`; a share or device path is refused with `PE0077` unless `any_recorded_path`, and a record holding only a file name, as rustc's do, has no path to look at), then in the caller's local stores and `_NT_SYMBOL_PATH`'s local directories (never a URL or a share), under `<name>/<GUID><AGE>/<name>` and its two-tier form, held to the image's identity by rdex's own bounded MSF reader (the information stream's GUID and age, the DBI header's age), in every feature set. Another build's file is passed over (`PE0379`), a damaged one too (`PE0380`), a `.pd_` is refused by name (`PE0381`), and a miss names every place looked (`PE0378`); `find_pdb_with_diagnostics` returns those findings. The options object is the image search's, so `DiskImageOptions::searching()` turns both on.

3 changed one of them) in the last row, and the four version 4 added (R1) in the seeds row; versions 5 and 6 moved the baseline and changed no item; version 7 added fifteen (task FACADE2) in the PE image, rebuilt imports and memory rows, and version 8 changed one of them, `MappedSection`; version 9 added twelve (task R8) in the cancellation row; version 10 added twenty-eight (task FACADE3) in the PE image, function map and last four rows, and version 11 changed one of them, `Demangled`; version 12 (task FUZZ-F1, a declared break) changed `PeImage` — `image()` answers a `SparseImage` — and added eleven: `SparseImage` in the PE image row, `relocation_blocks_typed` in the base relocations row, and — in fix round 1 of the same task, the same version, nothing pushed between — the eight of `byte_source` in the PE image row and `remu64::memory::Stretch` in the memory row; version 13 (task DEMANGLE-SIG) added thirty-one, the structure of an MSVC name, in its own row; version 14 (task R25, a declared break) changed `PeExport` — every name of its slot, the first in table order as `name` — and added five, the export notes doors, in the exports row; version 15 (task R27, a declared break: `DiskImageOptions`'s fields went private as it entered the facade) added seven, a dump module's image from disk and the view's one search's answer per module in the minidump disk-images row, and `MinidumpMemory` (what `DumpWithDiskImages::dump` answers) in the minidump loader row; version 16 (task P4) added twenty-one, the virtual-call query, the evidence vocabulary and the two ids an answer names, in their own row; version 17 (task K1) added twenty-four, the heaps of a dump, in their own row; version 18 (task PEB-TEB64) added seven, the PEB of each world of a dump, in their own row; version 19 (task K2) added eighteen, the object census, in its own row, then six more in stage GREEN part 2 (the typed words of a reported object) and four in fix round G5 (an object's lifecycle, apart from its identity) and one in fix round G5b (`TypesReason`), and — task WOW64-CTX folded into the same unpublished version — three, a thread's context at a width, in its own row, and — task MODSRC folded in the same way — twelve, the authoritative module set of a dump, in its own row (`HeaderVerdict` on each `SetModule`); version 20 (task FACTS20, your R30) added nine, the debug directory and its coded refusal, in its own row, and one, `ObjectExtent`, in the object-at-an-address row; version 21 (task K3b, plan K3, published) added thirty-three, the data map of a module, in its own row, and — task K3f folded into the same unpublished version — three, the ceilings of the widths and strings it reads from the code, in the same row, and — task K3d folded in the same way — two, the CRT functions an emulation certificate identified, in the same row, and — task K3e folded in the same way — six, the ceilings of the initializer search, in the same row, and — task K3g folded in the same way — six, a dump item's current value and its edge into the census and the dump door's four ceilings, in the same row, and — task K3h folded in the same way — thirteen, every other ceiling the data map runs under, in the same row, and — task K3h-g folded in the same way — one, `MAX_DATA_PROOFS_PER_RULE`, the proofs of one rule an item keeps, in the same row; version 22 (task R38.4, your R38.4) added twenty-five, type recovery's whole vocabulary, in the types-without-the-function-map row, and — task R38.2 folded into the same unpublished version — one, the delay-load memory door with diagnostics, in the imports row; and fix round 1 made it a declared break (reviews I3 and M1: every field-carrying variant of those enums `#[non_exhaustive]`, and `data_map::RttiObject` out, `rtti::RttiObject` in, in the types and data map rows); version 23 (task ARCH-AUDIT-2a1, written as 22 on its branch and renumbered when it merged after R38) added thirty-one, one process as captured, every byte with its origin, in its own row; version 24 (task ARCH-AUDIT-2a2) added twenty-three, a dumper's folder as one process snapshot, its key and both WoW64 worlds, in its own row; version 25 (task R39) added one, the digest of the code that produced this rdex, in its own row; version 26 (task R40, your R40) added fifteen, an image's language from its resources, in its own row; version 27 (task FACADE4, your R19′, R20 and the R8 repeat, written as 26 on its branch and renumbered 27 when it was rebased onto R40's 26) added thirty-seven: a function's frame from its `UNWIND_INFO` with the readers under it in their own row, the mapped section table in the PE image row, and the two cancellable rebuilds in the rebuilt-imports row; version 28 (task R22, your R22, published) added twenty-eight, the CRT helpers by role and behaviour and their two ceilings, in their own row. **The number above is derived, not counted by hand:** `facts_test::the_handoff_says_the_facade_version_and_item_count_the_record_does` reads this file and `rdex/facts.recorded` and is red if they disagree — it was wrong by eight (267 against 275) until task K2 stage GREEN part 2, and the version table below stopped at 16. (Paths below are where each item is defined):

| group | items |
|---|---|
| PE image | `limits::MAX_IMAGE_SIZE`; since version 10 (FACADE3, your R15): `limits::MAX_PDATA_FILLER_RUN`; `pe_image::{PeImage, PeLoadError, MappedHeaders, mapped_headers}`; `pe_inspect::PeInspect`; since version 7 (FACADE2): `pe_image::{MappedSection, ImageMemory}` (what `PeImage::sections` and `PeImage::as_memory` answer); since version 10 (FACADE3, your R14.5): `pe_image::ImageSource` (what `PeImage::source` answers); since version 12 (FUZZ-F1): `sparse_image::SparseImage` (what `PeImage::image` answers: the address space with only its present bytes stored, §0) and `byte_source::{ByteSource, Chunk, Chunks, CancellableChunks, GapKind, SliceGap, ModuleBytes, CANCEL_CHUNK}` (how to read an image's bytes, or a dump module's, whatever holds them: §0's FUZZ-F1 row); since version 27 (FACADE4, your R20): `pe_image::{mapped_sections, MappedSectionsError}` (a mapped module's section table out of its headers alone, §0's FACADE4 row) |
| exports | `pe_exports::{PeExport, PeExportTarget, PeExportsError, read_pe_exports, read_pe_exports_typed, read_pe_exports_from_memory, read_pe_exports_from_memory_typed}`; since version 14 (task R25, your R25.2): `pe_exports::{read_pe_exports_with_notes, read_pe_exports_with_notes_typed, read_pe_exports_from_memory_with_notes, read_pe_exports_from_memory_with_notes_typed, read_pe_exports_with_diagnostics}` (the walk's notes, each with its PE code), and `PeExport` carries every name of its slot (version 14's break, §0) |
| imports, delay imports (R2) | `pe_imports::{PeImport, ImportName, ImportNote, PeImportsError}`; files: `read_pe_imports`, `read_pe_imports_typed`, `read_pe_imports_with_notes`, `read_pe_imports_with_notes_typed`, `read_pe_imports_with_diagnostics`, `read_pe_delay_imports`, `read_pe_delay_imports_typed`, `read_pe_delay_imports_with_diagnostics`; a module in a dump: `read_pe_imports_from_memory`, `read_pe_imports_from_memory_typed`, `read_pe_imports_from_memory_with_notes`, `read_pe_imports_from_memory_with_notes_typed`, `read_pe_delay_imports_from_memory`, `read_pe_delay_imports_from_memory_typed`; since version 22 (task R38.2, published): `read_pe_delay_imports_from_memory_with_diagnostics`, and the method `ParsedImage::with_delay_imports_and_diagnostics` (fix round 1, review I1: a delay table handed in with its `PE0122` and `PE0016`) |
| imports rebuilt out of a dump (wave 6 task 7; in the facade since version 7, FACADE2) | `pe_imports::iat_range_from_memory` (the `iat` range to hand in); `pe_imports_rebuild::{rebuild_imports_from_memory, rebuild_imports_from_memory_typed, rebuild_imports_from_memory_with_diagnostics, rebuild_delay_imports_from_memory, rebuild_delay_imports_from_memory_typed, find_iat_candidates, find_iat_candidates_typed}`; what they name: `pe_imports_rebuild::{ExportsOf, RebuiltImports, UnresolvedSlot, PeImportsRebuildError}`; since version 27 (FACADE4, your R8 repeat): `pe_imports_rebuild::{rebuild_imports_from_memory_with, rebuild_delay_imports_from_memory_with}` (§7) |
| exception directory | `pe_exception::{PeRuntimeFunction, PeExceptionError, HandlerNames, chain_parent, read_pe_exception_directory, read_pe_exception_directory_typed, read_pe_exception_directory_from_memory, read_pe_exception_directory_from_memory_typed}` |
| a function's frame from its `UNWIND_INFO` (task FACADE4, version 27, published; your R19′) | the door: `frame_facts::{frame_facts, frame_facts_resolving, FrameFacts, FrameFactsError, ChainLink, SavedRegister, SaveHow, FrameRegister, MachineFrame, Epilogs, Handler}` (§0's FACADE4 row); the readers under it, so you render `UNWIND_INFO` without a decoder of your own (your alternative, kept beside the door): `pe_exception::{read_unwind_info, read_unwind_info_typed, UnwindInfoError, UnwindInfoPart, UnwindInfo, UnwindCode, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UNW_FLAG_CHAININFO, RUNTIME_FUNCTION_INDIRECT, HandlerKind, identify_handler_by_code, resolve_handler_kind}`, `limits::MAX_CHAIN_DEPTH`, `unwind::{virtual_unwind, HandlerType, Unwound, ContextPointers, epilogue_at, Epilogue, StackAdjust, Terminator}` |
| Probing one function (R21, version 29, published) | function_probe input/report/endings/provenance/bindings, sentinel helpers, limits and codes; winapi handler registration/role/trace and typed refusal kinds. `function_probe::ProbeNameSource` leaves the function map's `NameSource` intact. The oracle execution doors are `probe_function` and `probe_function_with` (§1.7). |
| CRT helpers by role and behaviour (task R22, version 28, published; your R22) | the door and its answer: `crt_helpers::{crt_helpers, CrtHelperOptions, CrtHelpers, CrtHelper, CrtHelperKind, CrtHelperCandidate, CrtHelpersPartialReason}`; what decided the role: `crt_helpers::{HelperBody, Identity, IdentitySource, CrtHelperNameSource, AnchorShape, ShapeEvidence}`; the effect, its ABI and its runs: `crt_helpers::{Effect, HelperAbi, ObservedAbi, SpEffect, StackTouch, HelperExit, MismatchPath, FailureReport, GprSet, CertificateRun, RunInputs, RunEnding, RunLimit}`; the ceilings: `limits::{MAX_CRT_HELPER_CANDIDATES_PER_SHAPE, MAX_CRT_HELPER_STEPS_PER_IMAGE}` (§1.4's "CRT helpers by role and behaviour"; `crt_helpers::certify_at` and what only it answers stay at the module path) |
| seeds | `pe_seeds::{Seed, EntryKind, CxxFuncletKind, entry_points_with_diagnostics, scope_seeds, cxx_seeds}`; `pointer_tables::{PtrTable, TableShape, TableEnd, PointerTablesError, pointer_tables_with_diagnostics}`; `rtti::TypeInfo`; since version 4 (R1): `parsed_image::ParsedImage`, `pe_seeds::{scope_seeds_from_parsed, cxx_seeds_from_parsed}`, `pointer_tables::pointer_tables_from_parsed` |
| minidump: loader, captured memory (R4), streams | `minidump_loader::{MinidumpLoader, ExceptionRecord}`; `minidump_memory::{CapturedRegion, ProtectionSource}`; since version 15 (R27): `minidump_memory::MinidumpMemory` (what `DumpWithDiskImages::dump` answers); `minidump_streams::MiscInfo` |
| minidump: stacks, crash, hidden modules | `call_stack::{Frame, FrameKind, WalkStop}`; `minidump_modules::{CrashSummary, HiddenModule, HiddenEvidence}`; `peb::LdrList` |
| minidump: modules' images from disk (R27, version 15; part of your R24) | `minidump_modules::{DumpWithDiskImages, DiskImageOutcome, DiskImageRefusal, IdentityCheck, RecordedPathShape, DiskImageOptions}` — the view `memory_with_disk_images()` answers, its per-module answer (`disk_image_outcome`, `disk_image_outcome_if_searched`) and what that answer names, and the options of `module_image_from_disk_with`, whose `Default` is the view's search and whose fields are private since version 15's break — build them with `new()`/`default()` and `store`, `nt_symbol_path`, `any_recorded_path` (§0's R27 row) |
| process | `process_trait::{ProcessTrait, ProcessArchitecture, VmMemory, ModuleInfo, ModuleHit, HandleEntry, DynamicFunctionTable}`; `thread_context::ThreadContext` |
| diagnostics | `diagnostics::{Diagnostics, Refusal, Severity}` |
| memory (remu64's) | `remu64::memory::{MemoryTrait, Permission}` — the facade's signatures take and return them, so they are here; since version 7 (FACADE2) `remu64::memory::MemoryRegionRef`, what `MemoryTrait::find_region` answers; since version 12 (FUZZ-F1) `remu64::memory::Stretch`, what `MemoryTrait::stretch_at` answers; your `remu64::Engine` code keeps importing from remu64 |
| function map (R7, versions 2 and 3) | `function_map::{FunctionMap, FunctionMapFingerprint, Hit, Function, Candidate, DataSymbol, DataKind, Evidence, Name, HeaderName, NameSource, FunctionCode}`; `clr_metadata::Token` (inside `Evidence::MethodDef`). None of them can be built or exhaustively matched outside rdex: every enum here and every struct with public fields is `#[non_exhaustive]` (`Hit` since version 3, a declared break — §0's `Hit` row); `FunctionMap` and `FunctionMapFingerprint` have only private fields; `Token` is the exception, a `pub u32` newtype, because an ECMA-335 token is a `u32`. Not in: `clr_metadata::ManagedImage` with the rows under it (behind `FunctionMap::managed()`). `FunctionMap`'s `==` is "the same facts", diagnostics excluded — §0's R7 row |
| cancellation (R8, version 9) | `cancel::{CancelProbe, Cancelled, ReadOptions, probe_from_flag, is_cancelled}`; `function_map::FunctionMapOptions`; `pointer_tables::{PointerTableOptions, pointer_tables_from_parsed_with}`; `pe_seeds::{scope_seeds_from_parsed_with, cxx_seeds_from_parsed_with}`; `pe_imports_rebuild::find_iat_candidates_with`; `rtti::SymbolLookup` (the trait `pointer_tables_from_parsed_with`'s optional `symbols` argument names) — §7 says what each door does when its probe answers `true` |
| base relocations (FACADE3, version 10, your R17.1) | `pe_relocations::{relocation_blocks_of, relocation_blocks_of_typed, RelocationSource, RelocationBlock, RelocationWalkError, RelocationRefusal, IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_HIGH, IMAGE_REL_BASED_LOW, IMAGE_REL_BASED_HIGHLOW, IMAGE_REL_BASED_HIGHADJ, IMAGE_REL_BASED_DIR64}`; `pe_load_note::{LoadNote, ExportTable}` (what the walk names what it accepted with, and the table one of its variants names). The typed door's refusal keeps the blocks before a break. The walk takes a dump module's directory bytes alone — §0's FACADE3 row. Since version 12 (FUZZ-F1) a `PeImage` is not a `RelocationSource`; `pe_relocations::relocation_blocks_typed(&PeImage)` is its typed walk. Since task R26.1 (your R26.1; additive, facts version unchanged: a new variant of the `#[non_exhaustive]` `LoadNote`, no facade item) the walk of a lenient image (every `from_mapped_memory*` image, and `load_lenient`) that stops at the image's entry ceiling says so in the notes it returns. The last note is then `LoadNote::RelocationSitesCapped { limit, kept, omitted }`, and its `code()` is `PE0134`. That is a `PE0xxx` code: this is the one note outside the `PE1xxx` leniency catalogue, and it is not in `LoadNote::CODES`, so `CODES.contains(&note.code())` is no test of whether a value is a `LoadNote` (fix round 1, M2). `Refusal::from(note)` makes it `Degraded`, subject `relocations`. Before R26.1 the cut reached only the diagnostics of a load that moved the image. That load now records the walk's note once in `diagnostics()`, with the same code, severity and sentence as before, and not in `load_notes()`, which stays the loader's leniencies. So route walk notes as you route PE1015, and the cut arrives as PE0134. Do not also copy a moved load's `diagnostics()` PE0134 for the same walk |
| types without the function map (FACADE3, version 10, your R17.2) | `rtti::{recover_types_typed, recover_types_from_memory_typed, recover_types_with, recover_types_from_memory_with, RecoverOptions, PeRttiError}`; since version 22 (task R38.4, your R38.4, published): the vocabulary of the answer, `rtti::{Abi, BaseOffset, BaseRef, Class, ClassHierarchy, HierarchyStatus, ItaniumHeader, MsvcHeader, PathSearchCap, PathSearchTruncated, RttiKind, RttilessVTable, RustHeader, Slot, SlotKind, SymbolSource, TypeDescriptor, TypeDescriptorId, TypeKind, VTable, VTableEnd, VTableHeader, VTableKind, VptrWrite, Vtt}`, and since fix round 1 (the M1 ruling) `rtti::RttiObject` too — the data map's enum of that name, `RttiKind` under another name, is gone; every field-carrying variant of these enums is `#[non_exhaustive]` (review I3; §0) |
| where a `.pdata` primary's code begins (FACADE3, version 10, your R15) | `function_map::{pdata_start, PdataStart}` — the function map's own rule, one code path with the map's |
| demangling (FACADE3, version 10, your R18) | `demangle::{any, Demangled, Flavor, DemangleError}`; `Demangled` is `#[non_exhaustive]` since version 11, a declared break (§0's FACADE3 rows) |
| the structure of an MSVC name (DEMANGLE-SIG, version 13, your stage CS) | `demangle::msvc_structured`; `demangle::msvc_signature::{MsvcStructured, MsvcSymbol, MsvcFunction, MsvcVariable, FunctionClass, Member, MemberKind, Access, Thunk, FunctionType, CallingConvention, RefQualifier, StorageClass, MsvcType, Builtin, ClassKind, Qualifiers, PointerType, PointerKind, ArrayType, MsvcName, NameComponent, TemplateArgument, SymbolArgumentKind, Operator, StructureRefusal, SymbolKind, Construct, LimitKind, KEY_VERSION}`, every type `#[non_exhaustive]`; `MsvcFunction::key_bytes` is the canonical key (§0's DEMANGLE-SIG row) |
| C++ classes: the virtual-call query (task P4, version 16, your P4 sign-off) | `virtual_calls::{VirtualCallIndex, VirtualCallIndexBuilder, SlotCode, VirtualCallQuery, Receiver, SlotRef, VirtualCallAnswer, VirtualTarget, VirtualSlotKind, Completeness, OpenReason, XfgNarrowing, ClassKey, PersistableClassKey, ClassKeyRefusal, CLASS_KEY_VERSION}`; `evidence::{Tier, ObservedEvidence, ProofStep}` (the file `evidence.rs`, shared by every class-recovery phase); `rtti::{ClassId, VTableId}` (what a `VirtualTarget` names; `pub u32` newtypes like `Token`). Every enum and every struct with public fields is `#[non_exhaustive]`; the index, its builder and `SlotCode` have private fields (§0's P4 row) |
| the heaps of a dump (task K1, version 17, drafted for your sign-off in the K1 report and revised in its fix round 1 on your conditions) | `dump_heap::{walk_dump_heaps, HeapWalkOptions, HeapWalkLimits, DumpHeaps, HeapPlace, Heap, HeapKind, HeapWidth, FrontEnd, Discovery, LayoutFamily, HeapSegment, HeapBlock, BlockState, InternalKind, BlockOrigin, BlockProof, CrtDebugBlock, CrtBlockUse, HeapGap, HeapGapKind, HeapRefusal, HeapRefusalReason, HeapLimit}` (`HeapGapKind` because `byte_source::GapKind` already names a byte source's gaps). Every enum and every struct with public fields is `#[non_exhaustive]`; `DumpHeaps` keeps its lookup indexes private, `HeapWalkOptions` and `HeapWalkLimits` their fields (§0's K1 row) |
| the PEB of each world of a dump (task PEB-TEB64, version 18) | `teb_worlds::{ProcessEnvironmentBlocks, ProvenPeb, ProvenTeb, TebProof, TebRefusal, TebWidth, WOW64_TEB_DISTANCE}` — what `MinidumpLoader::process_environment_blocks` answers; `TebWidth` is exhaustive, the rest `#[non_exhaustive]` (§0's PEB-TEB64 row) |
| the object census of a dump (task K2, version 19, drafted for your sign-off) | `objects::{census, census_of_dump, prepare, heads_of, function_spans, write_facts, Census, CensusInput, CensusOptions, Prepared, ImageTypes, ImageSpan, FunctionSpan, ThreadRoots, VftableHead, VptrStore, ReportedObject, MAX_CANDIDATE_WORDS}`; since stage GREEN part 2 the words of a reported object are typed, not `&'static str`: `objects::{ObjectState, ObjectTier, ObjectLocation, ClassExactness, ObjectProof, CensusStatus}`, each with a `name()` that is the word the facts carry, so `write_facts` is their string projection. Since fix round G5 an object's lifecycle is its own answer, `ReportedObject::lifecycle: Option<Lifecycle>` (`LifecycleState` × `LifecycleBasis`, the reasons a `LifecycleReason` each), and the `cobject` facts line carries it in a tenth column. `ObjectTier` is the method's three tiers and **not** `evidence::Tier`: that one carries an `ObservedEvidence` inside `Observed` (the dump or run a fact was seen in) and has an `Inferred` tier the census never uses, while a census object's `observed` is "two independent proofs" and names no witness. `ThreadRoots::no_context` is the `Wow64ContextRefusal` itself, not its sentence. Every struct and every enum is `#[non_exhaustive]`. A word equal to a vftable head is a candidate; it is an object only with a proof. No engine registry is read. Since the integration of task MODSRC its modules are `MinidumpLoader::module_set`'s, not `list_modules`' (§0's MODSRC row) |
| a thread's context at a width (task WOW64-CTX, version 19) | `wow64_context::{ContextOfWidth, ContextSource, Wow64ContextRefusal}`: what `MinidumpLoader::thread_context_of_width` answers — the dump's own record for the presented world, the WOW64 CPU area named by a proven TEB64's `TlsSlots[1]` (or a compatibility-mode frame's low halves) for the 32-bit world of a 64-bit writer's WOW64 thread, or a refusal whose `code()` is one of `PE0200`..`PE0212`. All three are `#[non_exhaustive]`. The census reads each world's stack pointer through it; a refused world's `PE0191` message leads with the refusal |
| the authoritative module set of a dump (task MODSRC, version 19) | `minidump_modules::{ModuleSet, SetModule, ModuleProvenance, HeaderVerdict, HeaderLayout, ModuleExtent, TypedRun, ModuleName, ModuleNameSource, ModuleCapture}`; `limits::{MAX_MODULE_SET_NAME, MAX_MODULE_SET_NAMES_PER_BASE}`: what `MinidumpLoader::module_set` and `module_set_with` answer, with the codes `PE0220`..`PE0235` in its `diagnostics`. Every struct and enum is `#[non_exhaustive]`. `ModuleCapture` was `ModuleBytes` on the MODSRC branch: the facade already holds `byte_source::ModuleBytes`, and one name cannot be two items |
| the debug directory (task FACTS20, version 20, your R30.1) | `pe_debug::{read_pe_debug_directory, read_pe_debug_directory_from_memory, DebugEntry, DebugPayload, PdbInfo}`: every `IMAGE_DEBUG_DIRECTORY` entry of an image or of a module mapped in a dump, its payload decoded by type, the `RSDS` record as a `PdbInfo` (GUID, age, path). `DebugPayload` is `#[non_exhaustive]`; `DebugEntry` and `PdbInfo` stay plain structs of public fields, as they were before they entered the facade. Since R30-CODES (same version): `pe_debug::{read_pe_debug_directory_typed, read_pe_debug_directory_from_memory_typed, PeDebugError, DebugRange}` — the refusal typed, one variant per refusal, `code()` one of `PE0236`..`PE0243`, `to_refusal()` its `Refusal`; the `anyhow` doors' errors downcast to it. Both enums are `#[non_exhaustive]`. Since task R30.2 (your R30.2, folded into unpublished version 21, no item of its own) a refusal is at one of two levels: the directory's (`PE0236`..`PE0238`, and `PE0239`/`PE0240`/`PE0242`/`PE0243` about `DebugRange::Directory` or `DebugRange::Entry`) is still the whole answer; a payload's (`PE0239`..`PE0243` about `DebugRange::Payload`) is that entry's `DebugPayload::NotRead { size, refusal }`, the same `PeDebugError`, with the entry's header fields and every other entry beside it. A payload only in the file (`AddressOfRawData` 0, `SizeOfData` not) is `DebugPayload::FileOnly { size, file_offset }`, read by neither door (a `PeImage` keeps the mapped image, not the file). `PeSymbolizer` reads the public reader and names the refusal that denies it the `RSDS` record: `PeSymbolizer::debug_directory_refusal(base)` |
| an object at an address (task FACTS20, version 20) | `objects::ObjectExtent` — what a `ReportedObject`'s new `end` rests on (`Block`: the heap block it owns; `Vptrs`: one past its last vptr word), the range `Census::object_at(addr)` answers in (an inherent method of the facade's `Census`: `O(log n)`, the innermost object holding `addr`). `#[non_exhaustive]` |
| the data map of a module (task K3b, version 21, published 2026-10-11) | `data_map::{data_map, data_map_of_dump_module, data_map_of_memory}` with `DataMapInputs`, `DataMapOptions` and the answer `DataMap` (`items()` sorted and disjoint, children inside their parents; `item_at(rva)` the path to the innermost item, `innermost_at(rva)`; `crt_tables()`, `atexit()`, `diagnostics()`, `status()`), its items and their kinds (`DataItem`, `ItemKind` and the types it names — since version 22's declared break `ItemKind::Rtti` names `rtti::RttiKind`, and `data_map::RttiObject` is gone), the CRT tables and `atexit` registrations, and `limits::{MAX_DATA_CLAIMS_PER_IMAGE, MAX_DATA_ITEMS_PER_IMAGE}`, and (task K3f) `limits::{MAX_DATA_REFERENCED_ADDRESSES, MAX_DATA_STRING_BYTES, MAX_DATA_STRING_SCAN_BYTES}`: widths from the code's accesses (`Width::Accessed` with its access count), the referenced strings, `PE0258`; and (task K3d) `data_map::{CrtWrapper, CrtWrapperRole}`: a static CRT's `_initterm`, `_initterm_e`, `__dyn_tls_init` and `atexit` wrapper, each identified by running it in an emulation sandbox on sentinels (`CrtTables::wrappers`, the proof step `crt.emulation-certificate`), which lets a `/MT` image's CRT tables reach `Proven`; `PE0250`; `DataMapOptions::emulation_certificates(false)` turns it off; and (task K3e) `limits::{MAX_DATA_INITIALIZERS, MAX_INITIALIZER_BYTES, MAX_INITIALIZER_FLOW_STEPS, MAX_DATA_GLOBALS_WORK, MAX_GLOBAL_EXTENT_BYTES, MAX_VECTOR_ITERATOR_CERTIFICATES}`: a global's class from its initializer's final vptr store (`GlobalType::Class`, `GlobalType::ClassArray` through the certified vector constructor iterator, `CrtWrapperRole::VectorConstructorIterator`), the static `atexit` registrations (`DataMap::atexit`), `PE0251`..`PE0253`; and (task K3e-R1) a vtable item starts at its RTTI meta word, the pointer to its complete object locator, which is its first child, and `DataItem::address_point` gives the address point a vptr holds; and (task K3g) `data_map::{DumpValue, ObjectEdge}` and `limits::{MAX_DATA_DUMP_COMPARE_BYTES, MAX_DATA_ITEM_VALUE_BYTES, MAX_DATA_CENSUS_JOIN_OBJECTS, MAX_ONEXIT_ENTRIES}`: the dump door — each item's `ValueOrigin` against the module's file and its current value (`DataItem::current`, a pointer's `ObjectEdge` into `Census::object_at`), the census join (a class global `Observed`, or contested with `PE0252`, never a pick), a DLL's module-local onexit table decoded with the CRT DLL's cookie (`AtexitSource::DumpTable { slot, table }`), `DataMapOptions::dump_identity`, `PE0254`, `PE0255`, `PE0261`; and (task K3h, your condition that the limits are constants in `rdex::limits`) `limits::{MAX_DATA_NESTING_DEPTH, MAX_DATA_CONTESTED_PER_ITEM, MAX_DATA_CONTESTED_PER_IMAGE, MAX_DATA_PROOFS_PER_ITEM, MAX_DATA_DIAGNOSTICS_PER_IMAGE, MAX_DATA_ARBITER_STEPS, MAX_CRT_CONSUMER_CALLS, MAX_CRT_TABLE_SLOTS, MAX_CRT_SHAPE_WORDS_PER_IMAGE, MAX_CRT_CERTIFICATES, MAX_CERTIFICATE_STEPS, MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_SENTINELS}`: every other ceiling the data map runs under, the arbiter's, the CRT search's and the emulation certificate's (the last was the sandbox's private constant), so every limit a `PE0259` or `PE0250` names is a facade constant — `limits.rs`'s test `every_data_map_ceiling_is_a_facade_constant` holds that. Every enum and every struct with public fields is `#[non_exhaustive]`; `DataMap`, `DataMapInputs` and `DataMapOptions` have private fields. (Task K3h-d) the two contested-claim ceilings are reported apart, `PartialReason::Ceiling { limit: "MAX_DATA_CONTESTED_PER_ITEM", .. }` and `"MAX_DATA_CONTESTED_PER_IMAGE"`, each with its own cap and count (they were one row, `"MAX_DATA_CONTESTED_PER_ITEM and MAX_DATA_CONTESTED_PER_IMAGE"`, which named the image's cap of 1 Mi with a count of 200 when one item reached its 64). (Task K3h-g) the dump door maps the module **as the process had it**: its captured pages, the file filling only pages the dump did not capture; a file whose section table differs from the captured one is set aside (no page, no value compared), captured headers that are not a PE's are laid out by the file's, and captured bytes that differ from the file where it would stand in are counted per section, each a `PE0262` (`dump-image-differs-from-file`; until K3h-g the door mapped the file whenever the disk-image search accepted one); an item keeps at most `limits::MAX_DATA_PROOFS_PER_RULE` (8) proofs of one rule and counts the rest per rule id in the new field `DataItem::repeated_proofs` (a vtable's `vptr.store` proofs, one per function storing it, reached `MAX_DATA_PROOFS_PER_ITEM` on 528 corpus modules); the string reader is charged by the bytes it looks at, and the `MAX_DATA_STRING_BYTES` `PE0259` names how far the longest run goes; a CRT table found by its bracket shape alone needs the code to name both its brackets. **What a data map costs (measured 2026-10-10, `cargo run -p rdex --release --example datamap_cost -- <dump> --door <dump/dump-census/memory/file> --module <name> --rounds 3`, and `--door pe` on a module file; one module per process; median of 3 rounds, no warm-up; the host was idle, about 3% CPU load, so these are close to its best; dated, not compared):** a large 64-bit game-client process dump (1523 MiB, all of it captured, 173 modules; load and module set 0.11 to 0.15 s; the process's working set after the load is 1530 MiB, the dump's mapped pages, and every peak working set below includes it). Times are the dump door's (`data_map_of_dump_module`, no census), then the file door's (`data_map` over the module's file as the disk-image search finds it on this host) and the memory door's (`data_map_of_memory` over the module as the dump holds it); items are every level's. *The main executable* (4.1 MiB): 99 ms, 105 ms; 41 items, complete; peak private bytes 15 MiB. The memory door refuses the headers the dump holds for it (`PE0244`, 2 ms). *The game-engine DLL, the largest one* (48.0 MiB): 1.22 s, 1.19 s, 44 items, complete, peak private 105 MiB; memory door 1.48 s, 11,038 items (7,828 RTTI, 1,610 vtables), complete, peak private 124 MiB. **Finding:** this module's file on disk is not what is mapped (no RTTI, 17 imports, no POGO), and the dump door builds its static map from the file whenever the disk-image search accepts one, so it maps the file's 44 items where the mapped image gives 11,038. **Fixed by task K3h-g, measured again 2026-10-11 on the same dump and host (same command, three rounds, one module per process, the host idle):** the engine DLL through the dump door 1.62 s (1.62 to 1.65), **11,038 items** (7,828 RTTI, 1,610 vtables), complete, peak private 175 MiB, with one degraded `PE0262` (the captured section table marks its first section read-execute where the file marks it writable, so the file is set aside); the memory door 1.53 s (1.52 to 1.58), the same 11,038 items, peak private 126 MiB. The main executable, whose captured headers are scrambled, is laid out by its file's headers over the captured pages: 184 ms, **351 items** (237 RTTI, 40 vtables), complete, peak private 19 MiB, one degraded `PE0262`, where the file alone gave 41. The embedded-browser DLL: 8.07 s (7.74 to 12.50), 763,404 items (634,244 top-level; 185,180 strings, 34,410 vtables), partial on two ceilings, `MAX_CRT_CONSUMER_CALLS` (64, reached 192) and `MAX_DATA_STRING_BYTES` (4096; the longest referenced run goes 54,436 bytes to its terminator); `crt_tables()` lists 42 candidate tables; peak private 2064 MiB over three rounds in one process (one round: 1210 MiB, against 815 MiB for the build before K3h-g in the same session; the map holds 174,000 more strings). Until K3h-g: *the largest module, an embedded-browser DLL* (127.0 MiB): 12.69 s (12.57 to 13.11), 12.36 s, memory door 6.77 s; 716,110 items (423,529 top-level; the memory door 582,628); **partial**, three ceilings: `MAX_CRT_CONSUMER_CALLS` (64, reached 196), `MAX_DATA_STRING_SCAN_BYTES` (64 MiB, reached 67,108,852), `MAX_DATA_PROOFS_PER_ITEM` (64, reached 868); peak working set 2707 MiB, peak private 1316 MiB (memory door 1085 MiB); `crt_tables()` lists 6,409 unclassified candidate tables, none of which is an item. *A GPU driver's compiler DLL* (75.4 MiB; this host has no file, so the dump door maps the dump's image): 2.53 s, memory door 2.63 s; 317,566 items, partial (`MAX_DATA_STRING_SCAN_BYTES`, `MAX_DATA_PROOFS_PER_ITEM` reached 2,164); peak private 607 MiB. *A GPU driver's user-mode DLL* (65.3 MiB): 2.08 s, 1.93 s, memory door 1.19 s; 213,197 items, partial (`MAX_DATA_STRING_SCAN_BYTES`); peak private 376 MiB. *An anti-cheat payload module* (26.5 MiB, no file): 1.20 s; 2,722 items, complete; peak private 76 MiB. *The census join:* the heap walk took 24 ms and the census 19.2 s (one run, 19,771 objects). With that census the dump door took 90 ms, 1.16 s, 12.43 s, 2.29 s, 2.02 s and 1.23 s on the six modules above, within the rounds' spread of its time without one, so the join costs nothing measurable; it made 4 and 7 items `Observed` in the browser and compiler DLLs; that process's peak private bytes were 1345 MiB, the census's 528 MiB plus the largest map. *The file door on a process dumper's saved module files* (the owner's second target, a 32-bit build of an older client; a directory of module images per process, no minidump): the main executable (1.7 MiB) 57 ms, 2,408 items; the game-engine DLL (47.4 MiB) 3.41 s, 13,819 items, peak private 166 MiB; the browser DLL (127.0 MiB) 4.73 s, 170,418 items, peak private 578 MiB; the GPU compiler DLL (75.4 MiB) 2.69 s, 142,296 items, 403 MiB; the GPU user-mode DLL (65.3 MiB) 0.87 s, 8,594 items; the UI DLL (33.2 MiB) 1.43 s, 11,048 items; a launcher process's executable (27.3 MiB) 1.14 s, 15,187 items. Every one is partial; five reached the contested-claims ceiling of one item (the report this task split). The dated record of the whole dump corpus is `rdex/tests/datamap_corpus.recorded` |
| one process as captured, every byte with its origin (task ARCH-AUDIT-2a1, version 23, published; your 2026-10-16 sign-off, vectre-41) | `process_snapshot::{ProcessSnapshot, SnapshotMemory, SnapshotParts, ModulePart, ThreadPart, PieceRef, SnapshotModule, SnapshotThread, SnapshotRegion, RegionState, RegionKind, SnapshotProducer, SnapshotRefusal, LayoutCheck, DeclaredIdentity}` — `MinidumpLoader::snapshot(&files)` or `ProcessSnapshot::from_parts(parts)`, then `snapshot.memory(OriginSet::IMAGE_STATIC)` (the closest set to `memory_with_disk_images`; `IMAGE` serves loader-written ranges and writable sections visibly, `CURRENT` captured bytes only) and `snapshot.origin_at(addr)` (reads no byte); `origin::{Origin, InitialKind, OriginSpan, OriginSet, OriginClass, ProducerEdit, ProducerEditKind}`; `loader_written::{LoaderWrittenKind, LoadConfigSlot}` (what `InitialKind::LoaderWritten` names); `piece_memory::{Piece, PieceMemory, PieceRefusal, AddressWidth}` (R37.1: pieces of files mapped, page cache not private memory, on a local fixed disk; elsewhere read through at most 32 MiB of 4 KiB windows, lending nothing; `PE0270`..`PE0276`); `limits::{MAX_SNAPSHOT_PIECES, MAX_SNAPSHOT_MODULES, MAX_SNAPSHOT_THREADS}` |
| a dumper's folder as one process snapshot, its key, both WoW64 worlds (task ARCH-AUDIT-2a2, version 24, published; your 2026-10-19 acceptance, vectre-41, A1-A5) | `dump_folder::{DumpFolder, DumpFolderRefusal, FolderPassport, FolderDialect, FolderModule, FolderRegion, FolderRegionKind, SkippedModule, DumperInfo, ProcessInfo}` — `DumpFolder::load(path, &ro)?.into_snapshot(&files)?` (the folder or either manifest path; `PE0280`/`PE0281` refuse it whole, every finding in `diagnostics()`), `snap.folder_passport()`; `process_snapshot::{SnapshotKey, SnapshotKeyVersion, KeyMismatch, KeyRefusal}` — `snap.key(&ro)` (selects the version this capture needs) and `snap.key_with(SnapshotKeyVersion::V1, &ro)` (your 182338d7 key, equal on all 21 corpus folders), `None` for minidump and pieces snapshots; `process_snapshot::{ProcessWorlds, ContextGroups}` — `snap.worlds()`, `snap.modules_in(TebWidth::Bits32)`, `snap.memory_in(TebWidth::Bits32, set)` (the old 32-bit view), `module.world`, `thread.context_groups`; `limits::{MAX_DUMP_MANIFEST_BYTES, MAX_DUMP_REGION_ROWS, MAX_DUMP_HOLES, MAX_DUMP_ARTIFACTS, MAX_DUMP_OBSERVATIONS, MAX_DUMP_PRODUCER_WARNING_CODES, MAX_PRODUCER_APPENDIX_BYTES}` |
| the digest of the code that produced this rdex (task R39 Phase A, version 25, published; your request for the cache epoch) | `producer::PRODUCER_DIGEST: [u8; 32]` — SHA-256, computed by `rdex/build.rs`, over every file under `src/` and `build/` and the `Cargo.toml` and `build.rs` of rdex, `remu64`, `vendor/cpp_demangle` and `vendor/undname` (each named below its crate's root, CRLF read as LF, sorted: two checkouts of one commit give one digest, as long as neither holds extra files — every file under those directories counts, tracked or not, so a stray backup under `src/` moves it), the enabled features, `rustc -vV`, the target and the compiler flags (`CARGO_ENCODED_RUSTFLAGS`). A compiler that does not answer `-vV`, or a value cargo did not set, fails the build by name. **Not covered:** the exact versions of rdex's crates.io dependencies, which your `Cargo.lock` fixes and you key beside it; the workspace root's `Cargo.toml` (profiles, the inherited `[workspace.package]` fields); the rest of `.cargo/config.toml`. **Outside this workspace** (rdex without `../remu64` and `../vendor/*` beside it) the build warns naming each missing crate, and the digest records each as absent, so it covers rdex's files and those absences, not the missing sources. `cargo package -p rdex` fails today for an unrelated reason (`rdex-cpp-demangle` is not on crates.io), so a path dependency on this workspace is the one layout you can have, and in it every crate is present. Any edit to a covered file moves it, comments included. An xtask guard holds the hashed roots to the path packages `cargo metadata` resolves rdex to build from (a literal `path`, `workspace = true` or a `[patch]` alike), so a new vendored crate cannot fall outside it, and refuses a path dependency with a `build.rs` or `build/`; `rdex/tests/producer_digest.rs` holds it to LF/CRLF equality, to an absent crate recorded by name and to the compiled-in value. Use it in place of hashing `../remu64/rdex`, `../remu64/remu64` and `vendor/*` yourself |
| an image's language from its resources (task R40, version 26, your R40, published) | `pe_resources::{resource_facts, resource_facts_from}` — a `PeImage`, or any bytes through a read closure; `pe_resources::{ResourceFacts, LanguageCount, TypeCount, ResourceId, VersionInfoState, VersionInfo, Translations, Translation}` — the languages with their leaves per type, and the `VS_VERSIONINFO` absent, read or refused with its `Translation` pairs; `pe_resources::{PeResourceError, ResourcePart, ResourceCeiling}` — the refusal, `PE0290`..`PE0304`; `limits::{MAX_RESOURCE_ENTRIES, MAX_RESOURCE_NAME_UNITS}` (§1.4) |
| x86 function discovery (task X86-RECALL, version 30, published) | `function_map::{CandidateReason, DiscoveryBound, X86DiscoveryTrace}`; `diagnostics::{X86_DISCOVERY_NO_RELOCATIONS, X86_DISCOVERY_SUMMARY, X86_JUMP_TABLE_CEILING, X86_PROMOTION_DEMOTED, X86_PROMOTION_ROUNDS_CEILING, X86_SCOPE_TABLE_READ, X86_SCOPE_TABLE_REFUSED}`; `limits::{MAX_X86_JUMP_TABLE_ENTRIES, MAX_X86_PROMOTION_ROUNDS, MAX_X86_SCOPE_RECORDS, MAX_X86_WORK_SCALE}`; version 30 also changed `pointer_tables::{TableShape, PtrTable}` (`ExtentRanges`) and `dump_heap::HeapRefusalReason` |
| shim DLLs and rebuilt imports (HOST-26300, version 30) | `pe_imports_rebuild::{ImportRebuildContext, ShimRedirect, rebuild_imports_from_memory_with_context_typed}`; `peb::LDR_FLAG_SHIM_DLL` |
| the C runtime's x87 helpers (version 31) | `crt_helpers::{X87Helper, X87Function, X87Role, X87Effect, X87Observed}` — what `CrtHelpers::x87` lists |
| run one function (R34, version 32; feature `emulate` except `PeProcess` and the limits) | `pe_process::PeProcess`; `limits::{EMULATE_MAX_ORIGIN, EMULATE_MAX_RETURNED_CEILING, MAX_GUEST_COMMIT}`; `emulate::{EmulationEnvironment, EmulateOptions, EmulateLimits, Call, Arg, Emulated, ReturnRegisters, Written, ApiCalled, Truncated, Author, Trace, Traced, StepRecord, Reg, RegisterValue, Place, TracedOrigin, OriginWriter, F80}` |
| the simulated world (versions 33 to 37, 39 and 40; feature `emulate`) | `emulate::{World, WorldFile, RegistryValue, WorldRegistry}` (33); `emulate::WorldLibrary` (34); `emulate::WorldProcess` (35); `emulate::WorldConnection` (36); `emulate::SavedState` (37, what `EmulationEnvironment::save` answers); `emulate::ProgramFile` (39, the unpacked program as a PE file); `emulate::WorldThread` (40) |
| x86 exception frames (task R22b, version 38) | `crt_helpers::{FrameHelper, FrameEffect, FrameEntry, FrameHandler}` — what `CrtHelpers::frames` lists; `pe_cxx_eh::{x86_cxx_frame, X86CxxFrame, TryBlock, CatchHandler, UnwindEntry, UnwindAction, PeCxxEhError}` |
| a mapped module's data directories and the export reader's bounds (version 41) | `pe_image::mapped_data_directory`; `limits::{MAX_EXPORT_ENTRIES, MAX_EXPORT_NAME_LENGTH}` |
| the cumulative emulation budget (version 42) | `remu64::budget::{Budget, BudgetResource}` — what `EmulateOptions::with_budget` takes and what a budget refusal names |

**What decided the list.** Every item your sources name from rdex: 41 items,
taken from `VectRE` `stage-quality-hardening` at `65807ea` (working tree of
2026-09-24) and pinned in `rdex/tests/vectre_imports.recorded`, whose
`source:` line says `items: 41`: a copy that lost a line is red, not a
smaller green. `facts_test::every_item_vectre_imports_from_rdex_is_in_the_facade`
fails if any of them is not in the facade (a module path must come from that
very module; a root path such as `rdex::Frame` is matched by name, and a
compile-time coercion, one per root path and held equal to the record's
root paths, says it is the same type). None was left out or replaced.
Beside those: R2's, R4's and (since version 4) R1's items; the `_typed` doors of the readers you call,
so a refusal can be matched as `PeExportsError` / `PeImportsError` /
`PeExceptionError` instead of `anyhow::Error::downcast_ref` (your IMG-6 —
`PeImage::load` itself still answers `anyhow` and `downcast_ref::<PeLoadError>`
stays the way for it); and the rdex types one field or signature away from
what you call (`ModuleInfo` from `list_modules`, `ModuleHit`/`FrameKind`/
`WalkStop` inside a `Frame`, `Refusal` inside `Diagnostics`, `PtrTable`/
`TableEnd`/`PointerTablesError` from `pointer_tables_with_diagnostics`,
`CxxFuncletKind` inside `EntryKind`, `MappedHeaders` from `mapped_headers`).
Stated exactly (checked by hand, 2026-09-24): the facade's free functions,
and the `ProcessTrait` methods you call (`list_modules`, `create_memory`,
`get_architecture`, `captured_ranges`, `handles`), name no type outside the
facade other than `std`'s and `anyhow`'s — hence `rtti::TypeInfo` (the
optional argument of `pointer_tables_with_diagnostics`). `ThreadContext` and
`DynamicFunctionTable` are in as dump facts (a thread's registers, a dump's
runtime function tables). The inherent methods of `PeImage` and
`MinidumpLoader`, and the other `ProcessTrait` methods, are not covered by
that sentence. Not in version 1: deeper payloads (the class and vtable ids
inside `TableShape` and `TypeInfo`, jump-table sites, unwind codes), the
executor and the emulator side of rdex and their surface (`SyntheticPeb`,
which only the default `ProcessTrait::synthetic_peb` answers, is the
executor's), and every reader you do not call. If you start naming one, say
so: it comes in as the next version, additive.

`MemoryTrait` and `Permission` are remu64's. The gate's `api` step checks
remu64's public API as well as rdex's, against the same
`rdex/semver-baseline.rev`, so a break to either of them is a declared break
that moves the baseline, and so (by the rule above) `FACTS_VERSION` too.
An undeclared one is red in the `api` step before it reaches you.

**What holds the number honest.** `rdex/tests/facts_test.rs`, in every
`cargo test -p rdex`: it parses `facts.rs` (a restricted grammar: comments,
`pub use` of named items from `crate::<module>::` or `remu64::memory::`, the
one constant; a glob, a name that is a `pub mod` of its module, a rename, a
`#[cfg]` or a `pub fn` is refused by line, because each would make the parsed
set differ from the compiled one), folds `facts.recorded`, and is red when an
item is added or removed without a new block, when
`rdex/semver-baseline.rev` names a commit other than the last block's
`baseline:` (a declared break the number has not heard of), when a block is
appended without raising `FACTS_VERSION`, when the number moves with nothing
changed, and when a removal, a `~` or a moved baseline sits in a block not
marked `breaking:`. The one edit those files cannot reveal, a block already
published and then edited in place, the gate's `api` step refuses: the
working tree's `rdex/facts.recorded` must extend, byte for byte, the copy
the branch inherited from `origin/main` (what was pushed) and from
`refs/facts/published` (what the gate published): the file at
`git merge-base HEAD <ref>`, not at the ref's tip, so a branch cut before a
block was published is never held to it. And anything after the published
text must open a new `version` block, so the last published block is closed
too. A clone with neither `origin/main` nor `main` is refused at the gate's
pre-flight (`[1/6]`) rather than passed: nothing to compare with is nothing
measured. A clone without the marker is not refused: it compares with
`origin/main` alone, and before the first green gate on a clone that has
not pushed, with nothing.

**What is published, and so where to pin from.** `refs/facts/published` is
a ref in remu64's clone that moves only at the end of a **green**
`cargo xtask gate` run on `main` (tree unchanged across the run, `HEAD`
unchanged, no uncommitted tracked change, no digested input that git does
not track, and git able to say so: task xtask A), to the commit it gated, and
only forward. Fast-forwarding `main`, probing it and resetting it back do
not move it. The gate's pass line ends with what the marker did
(`facts marker moved to <commit>`, `already at`, or
`not moved: <reason>`, a marker stranded behind a reset of `main`
included).

`refs/facts/*` is **local to that clone**. It is not under `refs/heads/`
or `refs/tags/`, so `git push` and `git fetch` do not carry it by default,
and another clone of remu64 has no marker (it compares with `origin/main`
alone). The marker means something only to a consumer of this checkout,
which is your path dependency on `../remu64`.

**Pin `FACTS_VERSION` from a commit at or behind `refs/facts/published` or
`origin/main`.** The ancestor check runs in remu64's clone, not in
VectRE's: `git -C ../remu64 merge-base --is-ancestor <commit>
refs/facts/published` (exit 0 means published; the same with
`origin/main`). A block on local `main` past both is **not yet final**, and
a fix round may still rewrite it before the next green gate publishes it.
After that, an edit committed on `main` is red in the `api` step, naming
`refs/facts/published`. The one deliberate override, when `main` itself is
rewritten, is `git update-ref refs/facts/published <commit>`, run by hand;
the gate never moves the marker backward or sideways.

**The semver baseline did not move for R11.** R11 is additive, and §5 moves
`rdex/semver-baseline.rev` only with a `breaking:` line, so version 1's
`baseline:` is the hash it already held (`392c056`). The baseline moves at
the next declared break; from then on, removing an item from the facade is
expected to be a break `cargo semver-checks` reports in the `api` step (its
`*_missing` lints are about public import paths, and the facade's are public;
not yet observed here, since no baseline has the facade). Until then the
facade test is what catches such a removal.

| version | date | change |
|---|---|---|
| 1 | 2026-09-24 | created, 76 items, baseline `392c056` (task R11) |
| 2 | 2026-09-24 | additive, +13 items (the function map, its fingerprint, `Hit` and its vocabulary; `clr_metadata::Token`), 89 items, baseline `392c056` unmoved (task R7) |
| 3 | 2026-09-24 | breaking: `function_map::Hit` is `#[non_exhaustive]` (`~ function_map::Hit`), 89 items, baseline moved to `9fc3aff` (task R7 fix round 1, commit `a8f3e9b`) |
| 4 | 2026-09-24 | additive, +4 items: `ParsedImage` and the three readers over it, 93 items, baseline `9fc3aff` unmoved (task R1) |
| 5 | 2026-09-24 | breaking, no facade item changed: `rdex::winapi::ExceptionState`'s five `pub` fields went private (§0, wave 6 task H2-C), 93 items, baseline moved to `9a51739` |
| 6 | 2026-09-24 | breaking, no facade item changed: `rdex::winapi::object` and `rdex::winapi::etw` gained their Windows limits (`CreateOutcome::TableFull`, `IssueRefusal`, `RegisterRefusal`; `open_named`, `duplicate` and `EtwProviders::register` re-typed) (§0, wave 6 task H2-D), 93 items, baseline moved to `e97cfe2` |
| 7 | 2026-09-24 | additive, +15 items: `pe_image::{MappedSection, ImageMemory}`, `remu64::memory::MemoryRegionRef`, `pe_imports::iat_range_from_memory` and the rebuild family of `pe_imports_rebuild` with the four types its signatures name, 108 items, baseline `e97cfe2` unmoved (task FACADE2, the owner-relayed request of 2026-09-24) |
| 8 | 2026-09-24 | breaking: `pe_image::MappedSection` is `#[non_exhaustive]` (`~ pe_image::MappedSection`; §0 FACADE2 row), 108 items, baseline moved to `4cd7765` (task FACADE2) |
| 9 | 2026-09-24 | additive, +12 items: `cancel::{CancelProbe, Cancelled, ReadOptions, probe_from_flag, is_cancelled}`, `function_map::FunctionMapOptions`, `pointer_tables::{PointerTableOptions, pointer_tables_from_parsed_with}`, `pe_seeds::{scope_seeds_from_parsed_with, cxx_seeds_from_parsed_with}`, `pe_imports_rebuild::find_iat_candidates_with`, `rtti::SymbolLookup` (named by `pointer_tables_from_parsed_with`), 120 items, baseline `4cd7765` unmoved (task R8, §7) |
| 10 | 2026-09-25 | additive, +28 items: `pe_image::ImageSource`; `pe_relocations::{relocation_blocks_of, relocation_blocks_of_typed, RelocationSource, RelocationBlock, RelocationWalkError, RelocationRefusal}` with the six `IMAGE_REL_BASED_*` and `pe_load_note::{LoadNote, ExportTable}`; `rtti::{recover_types_typed, recover_types_from_memory_typed, recover_types_with, recover_types_from_memory_with, RecoverOptions, PeRttiError}`; `function_map::{pdata_start, PdataStart}` (made public) and `limits::MAX_PDATA_FILLER_RUN`; `demangle::{any, Demangled, Flavor, DemangleError}`, 148 items, baseline `4cd7765` unmoved (task FACADE3, your R14.5, R15, R17, R18; §0's FACADE3 row) |
| 11 | 2026-09-25 | breaking: `demangle::Demangled` is `#[non_exhaustive]` (`~ demangle::Demangled`; §0 FACADE3 row), 148 items, baseline moved to `9766d30` (task FACADE3) |
| 12 | 2026-09-28 | breaking: `PeImage::image` answers `&SparseImage` (`~ pe_image::PeImage`; §0 FUZZ-F1 row); +11 items: `sparse_image::SparseImage`, `pe_relocations::relocation_blocks_typed`, `byte_source::{ByteSource, Chunk, Chunks, CancellableChunks, GapKind, SliceGap, ModuleBytes, CANCEL_CHUNK}`, `remu64::memory::Stretch`, 159 items, baseline moved to `412222b` (task FUZZ-F1 and its fix round 1); fix round 2, the same version: `GapKind::Relocated` (a word written after the load, which `slice` does not lend) and `Chunk` made `#[non_exhaustive]` — a match on it ends in an arm for a piece it does not know |
| 13 | 2026-09-29 | additive, +31 items: `demangle::msvc_structured`, the 29 types of `demangle::msvc_signature` and its `KEY_VERSION` (§0's DEMANGLE-SIG row), 190 items, baseline `412222b` unmoved (task DEMANGLE-SIG) |
| 14 | 2026-09-29 | breaking: `PeExport` carries every name of its slot — `name` the first in name-table order (was the last), `aliases` the rest, `names()` all — and is `#[non_exhaustive]` (`~ pe_exports::PeExport`; §0 R25 row); +5 items: `pe_exports::{read_pe_exports_with_notes, read_pe_exports_with_notes_typed, read_pe_exports_from_memory_with_notes, read_pe_exports_from_memory_with_notes_typed, read_pe_exports_with_diagnostics}`, 195 items, baseline moved to `a683880` (task R25) |
| 15 | 2026-10-01 | breaking: `DiskImageOptions`'s fields are private (builders only) as it enters the facade (§0's R27 row); +7 items: `minidump_modules::{DumpWithDiskImages, DiskImageOutcome, DiskImageRefusal, IdentityCheck, RecordedPathShape, DiskImageOptions}`, `minidump_memory::MinidumpMemory`, 202 items, baseline moved to `22516bd` (task R27 and its fix round 1) |
| 16 | 2026-10-02 | additive, +21 items: `virtual_calls::{VirtualCallIndex, VirtualCallIndexBuilder, SlotCode, VirtualCallQuery, Receiver, SlotRef, VirtualCallAnswer, VirtualTarget, VirtualSlotKind, Completeness, OpenReason, XfgNarrowing, ClassKey, PersistableClassKey, ClassKeyRefusal, CLASS_KEY_VERSION}`, `evidence::{Tier, ObservedEvidence, ProofStep}`, `rtti::{ClassId, VTableId}` (§0's P4 row), 223 items, baseline `a683880` unmoved (task P4) |
| 17 | 2026-10-02 | additive, +24 items: `dump_heap::{walk_dump_heaps, HeapWalkOptions, HeapWalkLimits, DumpHeaps, HeapPlace, Heap, HeapKind, HeapWidth, FrontEnd, Discovery, LayoutFamily, HeapSegment, HeapBlock, BlockState, InternalKind, BlockOrigin, BlockProof, CrtDebugBlock, CrtBlockUse, HeapGap, HeapGapKind, HeapRefusal, HeapRefusalReason, HeapLimit}` — the heaps of a dump (§0's K1 row), 247 items, baseline `a683880` unmoved (task K1) |
| 18 | 2026-10-02 | additive, +7 items: `teb_worlds::{ProcessEnvironmentBlocks, ProvenPeb, ProvenTeb, TebProof, TebRefusal, TebWidth, WOW64_TEB_DISTANCE}` — the PEB of each world of a dump (§0's PEB-TEB64 row), 254 items, baseline `a683880` unmoved (task PEB-TEB64) |
| 19 | 2026-10-03 | additive, +44 items: `objects::{census, census_of_dump, prepare, heads_of, function_spans, write_facts, Census, CensusInput, CensusOptions, Prepared, ImageTypes, ImageSpan, FunctionSpan, ThreadRoots, VftableHead, VptrStore, ReportedObject, MAX_CANDIDATE_WORDS}` — the object census of a dump — and, in the same unpublished version, `wow64_context::{ContextOfWidth, ContextSource, Wow64ContextRefusal}` (task WOW64-CTX) and `objects::{ObjectState, ObjectTier, ObjectLocation, ClassExactness, ObjectProof, CensusStatus}` (stage GREEN part 2, the typed words of a reported object) and `objects::{Lifecycle, LifecycleState, LifecycleBasis, LifecycleReason}` (fix round G5, 2026-10-05: the lifecycle reported apart from the identity) and `objects::TypesReason` (fix round G5b, 2026-10-06) and `minidump_modules::{ModuleSet, SetModule, ModuleProvenance, HeaderLayout, HeaderVerdict, ModuleExtent, TypedRun, ModuleName, ModuleNameSource, ModuleCapture}` with `limits::{MAX_MODULE_SET_NAME, MAX_MODULE_SET_NAMES_PER_BASE}` (task MODSRC, 2026-10-06: the authoritative module set of a dump, `HeaderVerdict` what decided each member's header; `ModuleCapture` was `ModuleBytes` on the MODSRC branch, renamed because `byte_source::ModuleBytes` is already in the facade), 298 items, baseline `22516bd` unmoved (tasks K2, WOW64-CTX and MODSRC) |
| 20 | 2026-10-09 | additive: `pe_debug::{read_pe_debug_directory, read_pe_debug_directory_from_memory, DebugEntry, DebugPayload, PdbInfo}` — the debug directory (your R30.1) — and `pe_debug::{read_pe_debug_directory_typed, read_pe_debug_directory_from_memory_typed, PeDebugError, DebugRange}` — its refusal, coded `PE0236`..`PE0243` (R30-CODES) — and `objects::ObjectExtent`, what `Census::object_at` answers in (§0's FACTS20 row), +10 items in all, 308 items, baseline `22516bd` unmoved (task FACTS20) |
| 21 | 2026-10-11 | additive, published 2026-10-11 (tasks K3b..K3i, plan K3): `data_map::{data_map, data_map_of_dump_module, data_map_of_memory, DataMapInputs, DataMapOptions, DataMap, DataMapStatus, PartialReason, DataItem, ItemExtent, ItemName, ContestedClaim, ItemKind, ClassRef, RttiObject, PointerTableShape, StringEncoding, PointerTarget, GlobalType, HeaderGlobal, HeaderStructure, Width, ValueOrigin, CrtTables, CrtTable, CrtTableKind, CrtEntry, CrtSearch, GlobalConstruction, AtexitRegistration, AtexitSource}` and `limits::{MAX_DATA_CLAIMS_PER_IMAGE, MAX_DATA_ITEMS_PER_IMAGE}` — the data map of a module, codes `PE0244`..`PE0246`, `PE0257`, `PE0259`, `PE0260` — +33 items; task K3f folded in `limits::{MAX_DATA_REFERENCED_ADDRESSES, MAX_DATA_STRING_BYTES, MAX_DATA_STRING_SCAN_BYTES}` and `PE0258` — +3 items; task K3d folded in `data_map::{CrtWrapper, CrtWrapperRole}` and `PE0250` — +2 items; task K3e folded in `limits::{MAX_DATA_INITIALIZERS, MAX_INITIALIZER_BYTES, MAX_INITIALIZER_FLOW_STEPS, MAX_DATA_GLOBALS_WORK, MAX_GLOBAL_EXTENT_BYTES, MAX_VECTOR_ITERATOR_CERTIFICATES}`, the variant `CrtWrapperRole::VectorConstructorIterator` and `PE0251`..`PE0253` — +6 items; task K3e-R1 added the method `DataItem::address_point`; task K3g folded in `data_map::{DumpValue, ObjectEdge}`, `limits::{MAX_DATA_CENSUS_JOIN_OBJECTS, MAX_DATA_DUMP_COMPARE_BYTES, MAX_DATA_ITEM_VALUE_BYTES, MAX_ONEXIT_ENTRIES}`, the field `DataItem::current`, the method `DataMapOptions::dump_identity`, the field `table` of `AtexitSource::DumpTable` and `PE0254`, `PE0255`, `PE0261`; task R30.2 (your R30.2) added the variants `DebugPayload::NotRead` and `DebugPayload::FileOnly` (a payload's refusal per entry, a payload only in the file) and the method `PeSymbolizer::debug_directory_refusal`, +0 items; task K3h folded in every other ceiling the data map runs under, `limits::{MAX_DATA_NESTING_DEPTH, MAX_DATA_CONTESTED_PER_ITEM, MAX_DATA_CONTESTED_PER_IMAGE, MAX_DATA_PROOFS_PER_ITEM, MAX_DATA_DIAGNOSTICS_PER_IMAGE, MAX_DATA_ARBITER_STEPS, MAX_CRT_CONSUMER_CALLS, MAX_CRT_TABLE_SLOTS, MAX_CRT_SHAPE_WORDS_PER_IMAGE, MAX_CRT_CERTIFICATES, MAX_CERTIFICATE_STEPS, MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_SENTINELS}` — +13; task K3h-g folded in `limits::MAX_DATA_PROOFS_PER_RULE`, the field `DataItem::repeated_proofs` and `PE0262` — +1, 372 items, baseline `22516bd` unmoved (task K3b; the full handoff row is task K3i's) |
| 22 | 2026-10-16 | **breaking** since fix round 1, published (task R38.4, your R38.4, widened by the owner's ruling of 2026-10-16 to every type of type recovery's answer): `rtti::{Abi, BaseOffset, BaseRef, Class, ClassHierarchy, HierarchyStatus, ItaniumHeader, MsvcHeader, PathSearchCap, PathSearchTruncated, RttiKind, RttiObject, RttilessVTable, RustHeader, Slot, SlotKind, SymbolSource, TypeDescriptor, TypeDescriptorId, TypeKind, VTable, VTableEnd, VTableHeader, VTableKind, VptrWrite, Vtt}` — the vocabulary `TypeInfo`'s fields are written in, so `VTable::ended_by` and `RttilessVTable::ended_by` are matched as `rdex::facts::VTableEnd`; every enum and every struct with public fields among them is `#[non_exhaustive]`, and since fix round 1 so is every variant that carries fields except `VTableHeader`'s three (review I3; §0's row), and so are `PeRttiError`'s five (`~ rtti::PeRttiError`, the controller's ruling), `ClassHierarchy` has private fields only, `TypeDescriptorId` is a `pub u32` index like `ClassId`; `TableEnd` is `rdex::facts::TableEnd` since version 1 — +26; the declared break of fix round 1 (the M1 ruling, §0's row): `data_map::RttiObject`, the same nine kinds as `rtti::RttiKind`, is removed and `ItemKind::Rtti` carries an `RttiKind` (`~ data_map::ItemKind`), which is what lets `rtti::RttiObject` be named here under its own name — −1; task R38.2 (your R38.2) folded in `pe_imports::read_pe_delay_imports_from_memory_with_diagnostics`, the memory door of the delay-load directory with the descriptors it leaves out named (`PE0122`), and the two `ImportNote` variants `ChainEnded` and `DelayDescriptorSkipped` (§0's R38.2 row) — +1; fix round 1 added the method `ParsedImage::with_delay_imports_and_diagnostics` (review I1, not an item) — 398 items, baseline moved to `fe9759a`, then `e8ca72b`, then `428cf9c` (`~ pe_imports::ImportNote`: its two R38.2 variants `#[non_exhaustive]`, `DelayDescriptorSkipped::attributes`, review of fix round 1, N8) |
| 23 | 2026-10-16 | additive, +31 items, 429 items, published (task ARCH-AUDIT-2a1; written as 22 on its branch, renumbered 23 when it merged after task R38's 22): the process snapshot, its origins, the pieces and their ceilings (the row above); `DiskImageOutcome::SetAsideByLayout`, `IdentityCheck::RsdsMatchedSizeOfImageEdited`, `DiskImageRefusal::IdentityUndecidable` and `TebProof::DeclaredByProducer` added at the ends of their enums; `MinidumpLoader::memory_with_disk_images` deprecated, its answers pinned exactly; the behaviour changes O3, D1, D2 and (c) in §1.4; fix round 1 added `DiskImageOutcome::NoIdentity` at the end of its enum, and `SnapshotRefusal`'s variants past `DumpMemory` |
| 24 | 2026-10-19 | additive, +23 items, 452 items, published (task ARCH-AUDIT-2a2): the dumper folder door, the snapshot's key, its worlds and the folder's ceilings (the row above); `Origin::Restored`, `OriginClass::Restored`, four `ProducerEditKind`s, `SnapshotRefusal::{RestoreOutsideEdit, WorldsDisagree}` added at the ends of their enums; the two declared contract changes of §1.6; serde and serde_json required (the owner's O1) |
| 25 | 2026-10-20 | additive, +1 item, 453 items, published (task R39 Phase A, your request): `producer::PRODUCER_DIGEST`, the digest of the code that produced this rdex (the row above), computed by `rdex/build.rs`; baseline `428cf9c` unmoved |
| 26 | 2026-10-20 | additive, +15 items, 468 items with R39's 25, published (task R40, your R40; written as 26 after R39's 25): `pe_resources::{resource_facts, resource_facts_from, ResourceFacts, LanguageCount, TypeCount, ResourceId, VersionInfoState, VersionInfo, Translations, Translation, PeResourceError, ResourcePart, ResourceCeiling}` and `limits::{MAX_RESOURCE_ENTRIES, MAX_RESOURCE_NAME_UNITS}` — an image's languages and its `VS_VERSIONINFO` `Translation` pairs (§1.4), codes `PE0290`..`PE0304`; `read_pe_resources`' and `walk_resource_directory`'s `anyhow` errors now downcast to `PeResourceError`, sentences unchanged except `PE0298`'s (a byte source's refusal is wrapped, §1.4); the walker's new refusals reach every resource door (§1.4, fix round 1); baseline `428cf9c` unmoved |
| 27 | 2026-10-20 | additive, +37 items, 505 items, published (task FACADE4, your R19′, R20 and the R8 repeat; written as 26 on its branch, renumbered 27 when it was rebased onto task R40's 26): the frame-facts door and the `UNWIND_INFO` readers and unwinder under it (the frame row above), `pe_image::{mapped_sections, MappedSectionsError}`, `pe_imports_rebuild::{rebuild_imports_from_memory_with, rebuild_delay_imports_from_memory_with}`; codes `PE0310`..`PE0331`; baseline `428cf9c` unmoved |
| 28 | 2026-10-23 | additive, +28 items, 533 items, published (task R22, your R22): the CRT helpers door, its answer, the effect vocabulary and the two ceilings (the CRT helpers row above); codes `PE0332`..`PE0335`; baseline `428cf9c` unmoved (`cargo semver-checks` against the last declared baseline move `d296851`: no semver update required, rdex and remu64) |
| 29 | 2026-10-24 | breaking: RunError (+NoModel, non_exhaustive) and WinEnvState (non_exhaustive); additive R21 facade +78, 611 items, published. Baseline `28b6c709` under §5. Probe vocabulary available in every feature shape; the two execution doors require oracle. Read-only VectRE grep dated 2026-10-24 found no use of either broken type. |
| 30 | 2026-10-27 | breaking: `FunctionExtent::Pdata.ranges` is `ExtentRanges` (task PT-EXTENT-MEMORY, §0 row), and `rdex::winapi::Frame` gains `establisher_read` (§0's row, task FRAME-FACTS-OUTSIDE, 2026-11-06); `dump_heap::HeapRefusalReason::UnknownLayout` gains `ntdll_size_of_image` (HOST-26300 F1, joint declaration above); Frame is outside the facade, read-only VectRE grep of 2026-11-06 found no use; additive, +18 items, 629 items, published 2026-11-10 (task X86-RECALL): x86 structural direct-call discovery, on by default, and `FunctionMapOptions::without_x86_discovery` back to the same functions and candidates as version 29 (the fingerprint follows DOMAIN v2, and each candidate's `reason` is new); `CandidateReason`, `DiscoveryBound`, `X86DiscoveryTrace`, codes `PE0370`..`PE0376`, `MAX_X86_JUMP_TABLE_ENTRIES`, `MAX_X86_SCOPE_RECORDS`, `MAX_X86_PROMOTION_ROUNDS`, and `MAX_X86_WORK_SCALE` with the opt-in `FunctionMapOptions::with_x86_work_scale` (task X86-DUMP-BOUNDS; the §0 row says what it buys and that the caller owns the time); baseline `7b5485bb57f66f2ece41f6f3f3b6f00c8a21f4c2` under §5. The X86-RECALL additions are additive in the API. **Behaviour:** with discovery on, an x86 map has more starts and its candidates are refusal records, not hints (§1.4, the x86 paragraph of the candidate tier, with the measured precision and recall); every §0 row marked FACTS 30 is a behaviour change of this version, the unwinder's of task FRAME-FACTS-OUTSIDE among them. The measured cost (time and peak against version 29) is stated in this row when the performance task X86-NOCF-PERF closes. |
| 31 | 2026-12-04 | additive: the C runtime's x87 helpers (`CrtHelpers::x87`, `X87Helper` and its four types); 634 items |
| 32 | 2026-12-04 | additive: run one function — `PeProcess`, three ceilings, and under the feature `emulate` everything `rdex::emulate` has; 658 items |
| 33 | 2026-12-04 | additive: run a whole program, with files and a registry — `emulate::{World, WorldFile, WorldRegistry, RegistryValue}`, under the feature `emulate`; 662 items |
| 34 | 2026-12-04 | additive: a run's world can have libraries whose own code runs — `emulate::WorldLibrary`, under the feature `emulate`; 663 items |
| 35 | 2026-12-04 | additive: a run's result names the programs it started — `emulate::WorldProcess`, under the feature `emulate`; 664 items |
| 36 | 2026-12-04 | additive: a run's result names whom the program spoke to over the network — `emulate::WorldConnection`, under the feature `emulate`; 665 items |
| 37 | 2026-12-04 | additive: a call can start from the state another run left, and a run that its step limit stopped can go on (`EmulationEnvironment::save`, `Call::after`, `Call::resume`) — `emulate::SavedState`, under the feature `emulate`; 666 items |
| 38 | 2026-12-04 | additive: x86 exception frames — `CrtHelpers::frames` (`FrameHelper` and its three types) and `x86_cxx_frame` with six types; 677 items |
| 39 | 2026-12-04 | additive: unpacking — a run can stop at code it wrote (`Call::until_written_code`, `ProbeEnding::WrittenCode`), and a saved state can be written as a PE file with its imports (`EmulationEnvironment::program_file`) — `emulate::ProgramFile`, under the feature `emulate`; 678 items |
| 40 | 2026-12-04 | additive: a run's result says what the program wrote to another process and which code it started there (`WorldProcess::{written, threads, ran_before}`) — `emulate::WorldThread`, under the feature `emulate`; 679 items |
| 41 | 2026-12-05 | additive: `mapped_data_directory`, `MAX_EXPORT_ENTRIES` and `MAX_EXPORT_NAME_LENGTH` for bounded reads of a neighbour’s mapped export table; 682 items |
| 42 | 2026-12-05 | additive: `Budget` and `BudgetResource` for the environment-wide emulation ceiling and typed resource refusals; 684 items |
| 43 | 2026-12-07 | breaking: `CatchHandler.continuations` is a `Continuations` (`Exact`, `NeverReturns`, `Unknown { reason: ContinuationGap, found }`), not a `Vec<u32>` (`~ pe_cxx_eh::CatchHandler`, `+ pe_cxx_eh::{Continuations, ContinuationGap}`; your EH-FLOW E.2, agreed 2026-12-07); on x86 `Exact` is an upper bound and `NeverReturns` is sound; 686 items, baseline moved to `4ab2928` |
| 44 | 2026-12-07 | additive: `X86CxxFrame.prolog` (`X86EhProlog`: `PrologForm` `Inline`, `Helper { rva }` or `Unrecognized`, and `RecordAt` `Known(RecordPlace)` with `next_disp`, `handler_disp`, `state_disp` from `EBP`, or `Unknown { reason: RecordGap }`), and `crt_helpers::x86_cxx_frame_with(image, rva, Option<&CrtHelpers>)`, which places a helper-built record where rdex measured the helper puts it (your EH-FLOW E.3); 692 items |
| 45 | 2026-12-07 | additive: `X86CxxFrame.handler_target` (`X86HandlerTarget { rva, via }`, `HandlerTargetKind` `Import { iat_rva, library, name }`, `Forwarder { body_rva, inner_rva }` or `Unknown { reason: TargetGap, iat_rva }`, `is_cxx_frame_handler()`, `HOPS` jmp rel32 hops followed), and `crt_helpers::{X86CxxContext, x86_cxx_frame_in}`: the imports read once per image name the slot (your EH-FLOW E.4); 698 items |
| 46 | 2026-12-07 | additive: `X86CxxFrame.unwind_funclets` (parallel to `unwind_map`: `UnwindFunclet { action_rva, kind }`, `UnwindFuncletKind` `TailToDtor { object_disp, dtor_rva }`, `TailToDtorByPointer { pointer_disp, dtor_rva }` or `Body`) and `CatchHandler.x86_funclet` (`CatchFunclet { extent, exits }`, `FuncletExit` `Return`, `NoReturnCall`, `Trap`, `IntoClause` or `Unknown`), from the same walk as the continuations; through `x86_cxx_frame_in` a call to the import `_CxxThrowException` ends a path, so such a clause is `NeverReturns` even at `/Od`, and a jump into code two clauses share is followed (your EH-FLOW E.5); 702 items |
| 47 | 2026-12-07 | additive: the x64 C++ exception doors, as the metadata records them: `cxx_func_info_of_typed`, `read_cxx_func_info_typed`, `CxxFuncInfo`, `FuncInfo3`, `FuncInfo4`, `IpToState`, `SeparatedSegment`, `CxxHandlerKind`, `Layout` (your EH-FLOW E.6, part A); read alone, a v3 clause's continuations stay `Unknown(NotRead)`; 711 items |
| 48 | 2026-12-07 | breaking: `X86CxxContext` is `CxxContext` (same `new(image, helpers)`), `CatchHandler.x86_funclet` is `CatchHandler.funclet`, `FuncletExit::Return { at, eax }` is `Return { at, value }` (`- crt_helpers::X86CxxContext`, `+ crt_helpers::CxxContext`, `~ pe_cxx_eh::{CatchHandler, CatchFunclet, FuncletExit}`, `~ crt_helpers::x86_cxx_frame_in`; your EH-FLOW E.6, rename agreed 2026-12-07). New: `x64_cxx_func_info_in(image, function_rva, &CxxContext)` walks each x64 `catch` clause within its own `.pdata` range and chained parts: v3 clauses and v4 ones without recorded continuations return the address (`lea rax`), v4 ones with them an index (`mov rax, n`), mapped through them; a call to the import `_CxxThrowException` ends a path, and a path that runs out of the clause past a call (and its `nop`) is `FuncletExit::PastEnd`. `CatchFunclet.unreached` lists recorded continuations no path returns to (a diagnostic; it never widens `continuations`); `ContinuationGap::IndexOutOfRange`, `PeCxxEhError::UnwindInfo`. `RecordPlace` gains `base: RecordBase` (`Ebp`, or `EntryEsp` for a function that keeps no frame pointer and builds its record with pushes: displacements from `ESP` at entry, counted through every push and `sub esp, n`; your 23 Engine.dll functions), and `RecordPlace::starting_at(base, next_disp)` takes it. 713 items, baseline moved to `a66af22` |
| 49 | 2026-12-08 | additive: `CatchHandler.caught: Option<CaughtType>`, filled by every FuncInfo reader (`None` only from `CatchHandler::new`): `Any` for `catch(...)`, `Type { descriptor_rva, raw_name, name }` with the descriptor's name bytes (`.?AVexception@std@@`, `.H`, `.PEAD`) and their demangling (`class std::exception`, `int`, `char *`; `None` when the demangler refuses), or `Unknown { descriptor_rva, reason: CaughtTypeGap }` (`Unreadable`, `NotADescriptor`: not a `.`-led printable name, `NameTooLong`: no zero within 4096 bytes). The name is read after the descriptor's two pointers (4 bytes each on x86, 8 on x64); `pVFTable` and `spare` are not checked. `CatchHandler::adjectives_decoded()` gives `CatchAdjectives` (each `HT_*` bit, and `other` for the bits none names). Pinned on cl x86 and x64 (FH3 and FH4) catching `const std::exception&`, `Name` by value, `Name*`, `volatile int&`, `char*` and `...` (your EH-FLOW E.7). 716 items |
| 50 | 2026-12-08 | additive: `FuncletExit::NoReturnCall` gains `basis: NoReturnBasis`, and a call into a body of the image now ends a clause walk when that body is a statically linked `_CxxThrowException`, recognised by what it does: every path from its first byte reaches a call to `kernel32!RaiseException` (its import slot, or a `jmp [slot]` stub; the library `kernel32`, `kernelbase` or `api-ms-win-core-errorhandling-*`) with the proven constants `0xE06D7363` and `EXCEPTION_NONCONTINUABLE` (x86: the two words at `ESP`; x64: `ecx` and `edx`), before any `ret`; other calls are stepped over, and a `ret`, an indirect jump, a trap, a branch out of the code, an undecodable byte or the walk's budget (1024 instructions) refuses. `NoReturnBasis::ImportedThrow` is the import, as before; `RaisesCxx` is proven; `RaisesCxxAssumingEspBelowFrame` relied on a store through `EBP` into the frame the prologue reserved (`push ebp; mov ebp, esp; sub esp, L`, `EBP` never written) missing the pushed arguments where a call of unknown stack effect had left `ESP` unknown: today's x86 `/MT` body is this one (its WinRT path calls through `esi`), the x64 one is `RaisesCxx`. Such a call has `iat_rva: None`. `x86_cxx_frame_in` now walks a static image's clauses when it imports `RaiseException`. New door `CxxContext::with_process(modules, exports_of)` (the rebuild's `ModuleInfo` list and `ExportsOf`): a direct call to the address `RaiseException` has in a module named `kernel32.dll` or `kernelbase.dll` of the process is a raise too, for a dump whose import calls were bound to direct calls. x86 also follows `rep movsd` of a constant count from a constant address in a section of the image that is not writable and holds no relocation (read from the image's relocation directory) into the frame, so an `EXCEPTION_RECORD` template copied and pushed back is proven; the direction flag is taken clear (the calling convention), and a callee is taken to write its caller's frame only through an address it was given (a call forgets the frame once a frame address was pushed, stored, or is in a register). A body of your Engine.dll throw's shape, laid out by hand (since version 51; at version 50 the test carried the dump's bytes, which this repository does not keep), is pinned over this compiler's `/MT` body with this host's `kernel32`: `RaisesCxx`; refused with the raise in another module, a call elsewhere in kernel32, another code or flags 0 in the template, the template in a writable section or over a relocation, a count from an argument, the flags overwritten between the copy and the push. Pinned on cl x86 `/O2` and `/Od` `/MT` and x64 `/O2 /MT`, with negatives: another code, flags 0, flags from an argument or a register, a `ret` or an indirect jump on a path, another import slot, a call between the arguments and the raise, a store through another register, `EBP` written (your EH-FLOW E.9). 717 items |
| 51 | 2026-12-08 | additive: `UnwindFuncletKind` gains `TailCall { this: FrameThis, target: FuncletTarget }`, `Delete { pointer_disp, size: Option<u32>, target }`, `ConditionalTailCall { flag_disp, mask, this, target }` and `CallThenReturn { target }`; `FrameThis` is `At { object_disp }`, `ByPointer { pointer_disp }` or `Member { pointer_disp, offset }` (`mov ecx, [ebp+d]; add ecx, imm`, an `imm8` sign-extended), and `FuncletTarget` is `Rva(u32)` (after `jmp rel32` hops) or `Outside(u64)`, the address of a target outside the image, from the image's base (in a dump, another module: which one is yours to say). `TailToDtor` and `TailToDtorByPointer` keep their meaning and now also take one no-op (`90`, `66 90`, `0F 1F /0`) before the `jmp`; a `TailCall` is given where they are not (a member, or a target outside the image). `Delete` is `[push size;] mov r, [ebp+d]; push r` or `push [ebp+d]`, a `call`, exactly the arguments popped (`add esp, n` or `pop ecx`), `ret`. `ConditionalTailCall` is `mov r, [ebp+f]; and r, mask` (or `test`), `je` to an instruction that is `ret` (decoded at the target only; your dump has a stray byte between the `jmp` and that `ret`), `and [ebp+f], ~mask` with the same displacement, then the tail. `CallThenReturn` is `call; ret`; whether the callee returns is not claimed (your 9,134 `call terminate; ret` funclets). Nothing names a target a destructor or `operator delete`. Pinned on synthetic funclets of your groups' shapes, each with a one-byte negative (two no-ops, `ecx` from `esp`, a `jmp rel8`, one argument popped of two, another register pushed, `ret 4`, a mask not cleared, another flag cleared, a `je` to code, a `jne`); your group counts are the measure after adoption; 719 items |
| 52 | 2026-12-08 | additive: `UnwindFuncletKind::Call { this: Option<FuncletThis>, args: Vec<FuncletArg>, target: FuncletTarget, ends: CallEnd }`, given where no other kind is: up to 16 instructions that set registers (`mov r, imm32`, `mov r, [ebp+d]`, `mov r, [global]`, `lea r, [ebp+d]`, `add r, imm` on a frame word or address) and push arguments (`push imm`, `push r`, `push [ebp+d]`), no-ops between, then a `call` followed by `pop`s and `add esp, 4n` and `ret`, or, with nothing pushed, a `jmp`. `FuncletArg` is `Imm(u32)` (an address pushed as a constant is this too), `FrameWord { disp }`, `FrameAddress { disp }`, `FrameWordPlus { disp, offset }` or `GlobalWord(u64)`; `args[0]` is the first argument (the last pushed). `FuncletThis` is `Frame(FrameThis)` or `Imm(u32)`, `None` when the funclet does not set `ecx`; a global word in `ecx` is not this kind. `CallEnd` is `Return { popped }`, the words removed after the call whatever their count (your rule: proven when it equals `args.len()`), or `TailJump`. A funclet that sets `esp` or `ebp`, pushes a register nothing set, reads through a register, adds to a constant or a global word, returns with `ret n`, removes a part of a word, or pushes before a `jmp` is not this kind. Earlier kinds keep priority, so nothing they give changes; a `Delete` that pops one word of two is now a `Call` with `popped: 1`. Pinned on synthetic funclets of your groups' shapes (a constant argument, `this` a constant with and without a no-op, two frame words, the vector-iterator shape with a global word, a frame address, a bare `jmp`), each with a one-byte negative; 722 items |
| 53 | 2026-12-09 | additive, release window 1: `emulate::RunStats` on `Emulated.stats` (`Used` per limit, guest and API steps, `ImportCalls` with `CallsByModel` exact whatever `max_calls` cuts, `EndRegisters`, handler runs), `emulate::Measured` from `EmulationEnvironment::last_measured()`, `emulate::EngineStats` (remu64's `Engine::stats()`), `ProbeReport.imports`/`.api_steps`, `winapi::HandlerEnd` from `ProbeHandlerRun::ended()`; and `FI_EHS_FLAG`, `FI_DYNSTKALIGN_FLAG`, `FI_EHNOEXCEPT_FLAG`, `EH_MAGIC_NUMBER1`..`3` (asked by VectRE). +14, 736 items |
| 54 | 2026-12-10 | additive, asked by VectRE for W1 and W5 of its reverser-first order: the types `PeInspect`'s methods return (`Anomaly`, `ClrHeader`, `DigestAlgorithm`, `DvrtFixup`, `DvrtKind`, `DvrtPage`, `DynamicRelocation`, `DynamicRelocationTable`, `MsvcBuild`, `RichEntry`, `RichHeader`, `RichToolKind`, `SecurityFeatures`); `PeCertificate`, `read_pe_certificates`; `PeLoadConfig`, `GuardTable`, `GuardTableEntry`, `read_pe_load_config`, `read_guard_table`, `read_guard_cf_function_table`, `read_guard_address_taken_iat_entry_table`, `read_guard_eh_continuation_table`, `read_guard_long_jump_target_table`, `read_se_handler_table`; `PeResource`, `read_pe_resources_typed`, `find_resource`, `StringTable`, `string_tables`, `string_tables_with_diagnostics`, `EmbeddedImage`, `EmbeddedKind`, `embedded_images`, `PeResourceDataError`. All existed at the crate root; nothing changed but where they can be named. +35, 771 items |
| 55 | 2026-12-10 | additive, task PDB-STORE (asked by VectRE): `pdb_store::FoundPdb`, the answer of the new `DiskImageOptions::find_pdb` / `find_pdb_with_diagnostics`; codes `PE0378`..`PE0381`. +1, 772 items |

**Version 19, in one place** (unpublished; additive at baseline `22516bd`; +44 items, 298 in all). Three tasks, folded into one number because none was published before the next was ready: **K2, the object census** (29 items: `census_of_dump` and its parts, the typed words of a reported object, its lifecycle, `TypesReason`; codes `PE0190`..`PE0197`); **WOW64-CTX, a thread's context at a width** (3 items: `ContextOfWidth`, `ContextSource`, `Wow64ContextRefusal`; codes `PE0200`..`PE0212`; the census reads every world's stack pointer through it); **MODSRC, the authoritative module set** (12 items: `ModuleSet` and its parts, two limits; codes `PE0220`..`PE0235`; the census reads its modules from it, and `hidden_modules` shares its judgement of a header). No facade item changed signature, so no `breaking:` line and no baseline move; `hidden_modules`' changed refusals are behaviour, said in §1.1's row and in §0's MODSRC row.

**R21 migration (FACTS 29, published).** `rdex::winapi::RunError` gains
`NoModel` and becomes `non_exhaustive`; `rdex::winapi::WinEnvState` is
`non_exhaustive`. Match errors with a wildcard and build state through
`WindowsEnvironment`. The two probe doors require `oracle`, and
`ProbeNameSource` is the probe's name witness.

## 7. Cancellation (your R8; task R8, 2026-09-24)

**What you asked:** cancellation in every long rdex API through
`&dyn Fn() -> bool` or `&AtomicBool`, so closing a tab stops the work in
under 100 ms. **What you get:** an owned probe, one typed refusal, and a
`_with` door beside every long reader, each measured on this host's largest
images and a full dump.

**The vocabulary (`rdex::cancel`, in the facade since version 9):**

```rust
pub type CancelProbe = Arc<dyn Fn() -> bool + Send + Sync>;
pub fn probe_from_flag(flag: Arc<AtomicBool>) -> CancelProbe; // your one-line adapter:
//   Arc::new(move || flag.load(Ordering::Relaxed)), written once
#[non_exhaustive] #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cancelled;                                   // match as `Cancelled { .. }`
pub fn is_cancelled(error: &anyhow::Error) -> bool;     // for the anyhow doors
#[non_exhaustive] #[derive(Clone, Default)]
pub struct ReadOptions { /* private */ }                // new(), with_cancel(CancelProbe), cancel()
```

A probe is owned (the R9 design's I12): the options that carry it are
`'static + Send + Sync + Clone + Default` (pinned by
`rdex/tests/cancel_latency.rs::every_options_type_is_an_owned_shareable_value`),
so they can sit in a salsa input. R9-T4's `PrototypeOptions` takes this same
`CancelProbe` (the R9 design put the type in T4; R8 declares it, T4 reuses it).
With your `CancelToken` over an `Arc<AtomicBool>`:
`FunctionMapOptions::new().with_cancel(rdex::facts::probe_from_flag(token.flag()))`.

**The contract every door keeps** (`rdex::cancel`'s module doc; each held per
door by `cancel_latency.rs`):

1. no probe, no change — the `_with` door without a probe, or with one that
   never answers `true`, returns exactly what its door without options
   returns (the whole result's digest compared, on `mshtml.dll` and a dump);
2. a cancel is a refusal, never a partial result — once the probe answers
   `true` the door returns `Cancelled` (typed: the error enum's `Cancelled`
   variant, or `Cancelled` itself, or an `anyhow::Error` whose root is
   `Cancelled`), whatever it had built; a refusal the stopped work caused is
   not reported either;
3. a cancel after the work is done is not an error — the probe is asked
   only while work remains, and a token set during the last ask gives the
   complete result;
4. sticky — the first `true` cancels the call;
5. what a cancelled call built is freed off your thread, in every feature
   shape — yours (`default-features = false`) included: on one `std` thread,
   `rdex-cancel-reaper`, started by the first cancel that has anything to
   free and parked in `recv` for the rest of the process (fix round 1, F1;
   the first cut freed inline without `parallel`, and your shape then took
   75–101 ms per cancel on `msedge.dll`). Half a million starts' evidence
   lists took 61–72 ms to free on the Chromium image, a finished map as much
   again — that is why. The queue holds only what calls had already
   allocated (cancelled calls' work, and since fix round 4 the two dump
   buffers a probed call releases, below); if the thread cannot be started, the free happens
   inline, the one path on your thread (`rdex::cancel`'s `reap` doc argues
   the lifetime, the memory bound and process exit). Measured interference
   (the re-review's probe, release, your shape): a reaper freeing a
   cancelled Chromium build added at most 8 ms to the largest gap of a
   build running beside it. A buried value whose `Drop` panics is caught on
   the reaper thread, which lives on and frees the next batch (fix round 3,
   R7; pinned by `a_panicking_drop_does_not_kill_the_reaper`). The queue is
   unbounded, by decision (the re-review measured it, default shape):
   one thread frees the batches in series, about 140 ms per Chromium-sized
   batch; four and eight concurrent cancels of `msedge.dll` builds all
   returned in 18–23 ms and their batches drained in 0.44 s and 1.1 s, and
   the peak commit was the moment before the cancel — the queue never holds
   more than the calls had already allocated. Since fix round 4 the same
   thread also frees, when the call has a probe, the two buffers a dump
   read is done with before its scan starts (a module's pages copied out of
   the dump and the image loaded from them, a third of a gigabyte each for
   `msedge.dll`, 31–52 ms to free inline on a loaded host): memory the call
   was already done with, freed a few tens of milliseconds later.

**The doors (exact signatures):**

| reader | cancellable door | refusal on cancel |
|---|---|---|
| `FunctionMap::of` | `FunctionMap::of_with(image: &PeImage, types: Option<&TypeInfo>, options: &FunctionMapOptions) -> Result<FunctionMap, Cancelled>` | `Cancelled` |
| `FunctionMap::of_parsed` | `FunctionMap::of_parsed_with(parsed: &ParsedImage<'_>, types: Option<&TypeInfo>, options: &FunctionMapOptions) -> Result<FunctionMap, Cancelled>` | `Cancelled` |
| `FunctionMap::of_with_type_recovery` | `FunctionMap::of_with_type_recovery_with(image: &PeImage, options: &FunctionMapOptions) -> Result<FunctionMap, Cancelled>` | `Cancelled` (never a map "built without vtables" because the recovery was cancelled) |
| `FunctionMap::of_mapped_memory` | `FunctionMap::of_mapped_memory_with(memory: &dyn MemoryTrait, base: u64, types: Option<&TypeInfo>, options: &FunctionMapOptions) -> anyhow::Result<FunctionMap>` | root `Cancelled` |
| `FunctionMap::of_file` | `FunctionMap::of_file_with(file: &[u8], options: &FunctionMapOptions) -> anyhow::Result<FunctionMap>` | root `Cancelled` |
| `rtti::recover_types_with` | the same door: `RecoverOptions::with_cancel(self, CancelProbe) -> Self` (a private field; `==` compares probes by `Arc::ptr_eq`) | `PeRttiError::Cancelled` |
| `rtti::recover_types_from_memory_with` | the same door, the same option | `PeRttiError::Cancelled` |
| `pointer_tables_from_parsed` / `_with_symbols` | `pointer_tables_from_parsed_with(parsed: &ParsedImage<'_>, types: Option<&TypeInfo>, functions: &[PeRuntimeFunction], symbols: Option<&dyn SymbolLookup>, options: &PointerTableOptions) -> Result<(Vec<PtrTable>, Diagnostics), PointerTablesError>` | `PointerTablesError::Cancelled` (also when the private type recovery is the one cancelled) |
| `pointer_tables_from_memory_with_diagnostics` / `_with_symbols` | `pointer_tables_from_memory_with(memory: &dyn MemoryTrait, base: u64, types: Option<&TypeInfo>, functions: &[PeRuntimeFunction], symbols: Option<&dyn SymbolLookup>, options: &PointerTableOptions) -> Result<(Vec<PtrTable>, Diagnostics), PointerTablesError>` | `PointerTablesError::Cancelled` |
| `pe_seeds::scope_seeds_from_parsed` | `scope_seeds_from_parsed_with(parsed, handler_names: &dyn Fn(u64) -> Option<String>, options: &ReadOptions) -> anyhow::Result<(Vec<Seed>, Diagnostics)>` | root `Cancelled` |
| `pe_seeds::cxx_seeds_from_parsed` | `cxx_seeds_from_parsed_with(parsed, handler_names, options: &ReadOptions) -> anyhow::Result<(Vec<Seed>, Diagnostics)>` | root `Cancelled` |
| `pe_seh::read_pe_seh_targets_with` | `read_pe_seh_targets_with_options(image: &PeImage, symbols: &dyn Fn(u64) -> Option<String>, options: &ReadOptions) -> anyhow::Result<SehTargets>` | root `Cancelled` |
| `pe_identity::authentihash` | `authentihash_with(file: &[u8], algorithm: DigestAlgorithm, options: &ReadOptions) -> anyhow::Result<Vec<u8>>` | root `Cancelled` |
| `pe_image::checksum`, `checksum_matches` | `checksum_with(file, &ReadOptions) -> anyhow::Result<u32>`, `checksum_matches_with(file, &ReadOptions) -> anyhow::Result<Option<bool>>` | root `Cancelled` |
| `pe_anomalies::read_pe_anomalies` | `read_pe_anomalies_with(file: &[u8], options: &ReadOptions) -> anyhow::Result<Vec<Anomaly>>` | root `Cancelled` |
| `PeImage::from_mapped_memory` | `PeImage::from_mapped_memory_with(memory: &dyn MemoryTrait, base: u64, options: &ReadOptions) -> anyhow::Result<PeImage>` | root `Cancelled` |
| `find_iat_candidates_typed` | `find_iat_candidates_with(memory, base, modules: &[ModuleInfo], exports_of: &ExportsOf<'_>, options: &ReadOptions) -> Result<Vec<(u64, u32)>, PeImportsRebuildError>` (the probe is not asked inside your `exports_of`) | `PeImportsRebuildError::Cancelled` |
| `MinidumpLoader::hidden_modules_with_diagnostics` | `MinidumpLoader::hidden_modules_with(&self, options: &ReadOptions) -> anyhow::Result<(Vec<HiddenModule>, Diagnostics)>` | root `Cancelled` |
| `rebuild_imports_from_memory_typed` (task FACADE4, your R8 repeat, facts version 27) | `rebuild_imports_from_memory_with(memory: &dyn MemoryTrait, base: u64, iat: (u32, u32), modules: &[ModuleInfo], exports_of: &ExportsOf<'_>, options: &ReadOptions) -> Result<RebuiltImports, PeImportsRebuildError>` — the probe asked once before the IAT is read, every 64 of its pages, and before each owning module's exports are asked of your `exports_of` (never inside it); `rebuild_imports_from_memory` and `_with_diagnostics` are the same work: map the `RebuiltImports` as they do. Held by `cancel_latency.rs`'s `rebuild_imports` doors over the full dump of the test process, found rather than pinned | `PeImportsRebuildError::Cancelled` |
| `rebuild_delay_imports_from_memory_typed` (FACADE4) | `rebuild_delay_imports_from_memory_with(memory: &dyn MemoryTrait, base: u64, modules: &[ModuleInfo], exports_of: &ExportsOf<'_>, options: &ReadOptions) -> Result<RebuiltImports, PeImportsRebuildError>` — asked before the directory walk, every 64 slot reads, and before each owning module's exports | `PeImportsRebuildError::Cancelled` |
| `MinidumpLoader::thread_stacks_all` (FACADE4) | `MinidumpLoader::thread_stacks_all_with(&self, max_frames: usize, options: &ReadOptions) -> Result<Vec<(u32, Vec<Frame>)>, Cancelled>` — asked before each thread's walk, on every worker under `parallel`; never the stacks of some of the threads. Held by `cancel_latency.rs`'s `thread_stacks_all` door over the full dump | `Cancelled` |
| — (R21, FACTS 29; new oracle execution door) | `ProbeEnvironment::new_with(process, image, options)` asks during environment construction; `probe_function_with(&mut env, &input, &ProbeOptions::new().with_cancel(probe))` asks before execution, at instruction checkpoints and metered work. Cancel returns no partial ProbeReport. Drop cleanup releases the callback on return, stop, cancel and panic at both widths, including the x86 pop catalog. Measured 2026-10-24 with `cargo xtask host-lock -- cargo test --release -p rdex --features oracle --test cancel_latency function_probe_with_stops_within_100_ms -- --test-threads 1 --nocapture`. Reach: 2026-10-24, `cargo xtask probe-reach`, recorded in `rdex/tests/probe_reach.recorded`. Release host-lock measurement uses 2,000,000 steps (default 20,000 unchanged), both widths and 8 cancellation instants each: worst 0.03 ms; checkpoint gaps 0.25 ms x86/0.23 ms x64, below 100 ms. Completed fixture runs 615.6/626.3 ms with 31,251 asks each; build and environment construction excluded, caller-visible teardown included. | `ProbeRefusal::Cancelled` |
| — (task R22, facts version 28; a new door, cancellable from the start) | `crt_helpers(parsed, map, &CrtHelperOptions::new().with_cancel(probe)) -> Result<CrtHelpers, Cancelled>` — asked in the anchor scan, the listed symbols' walk and between certificates; never a partial answer for a cancel (a ceiling is `partial`, a cancel is `Err`). Held by unit tests (a cancel mid-scan, mid-answer); **not yet** a `cancel_latency.rs` door, so its latency is not measured | `Cancelled` |
| `ByteSource::chunks` (since FUZZ-F1 fix round 1) | `ByteSource::chunks_with(&self, at: u64, len: u64, probe: &CancelProbe) -> CancellableChunks` — items `Result<Chunk, Cancelled>`, the probe asked before every chunk, a held chunk at most `CANCEL_CHUNK` (1 MiB) so the work a caller does per chunk is bounded between two asks; pinned in `cancel_asks.expected` as `ByteSource::chunks_with (a strings scan)` | one `Err(Cancelled)`, then the walk ends |
| `VirtualCallIndex::resolve_all` (task P4, facts version 16) | `VirtualCallIndex::resolve_all_with(&self, queries: &[VirtualCallQuery], options: &ReadOptions) -> Result<Vec<VirtualCallAnswer>, Cancelled>` — the probe asked before each query, weighed by the work the one before took (candidates and classes visited, a stride of 1,024), never after the last; the index's build is not cancellable (linear in the `TypeInfo`, about 10 ms on Engine.dll-sized RTTI: `rdex/benches/virtual_calls.recorded`). Held by `cancel_latency.rs`'s `virtual_calls_resolve_all` doors over System32 and SysWOW64 `mfc140u.dll` (`mshtml.dll` states no RTTI vtable), found rather than pinned: not in `cancel_asks.expected` | `Cancelled` |
| — (task K1, facts version 17) | `dump_heap::walk_dump_heaps(loader: &MinidumpLoader<'_>, options: &HeapWalkOptions) -> Result<DumpHeaps, Cancelled>` (`HeapWalkOptions::with_cancel`, or `HeapWalkOptions::from(&ReadOptions)`) — there is no door without options; the probe is asked every 1,024 TEBs, per world, every 1,024 words of the heap-list search and region starts of the scan, per heap, every 64 blocks or chunks of a segment, every 64 LFH subsegments and 64 candidates of the segment LFH key search, per segment heap's large-block tree, and per heap at the start of the last pass — never after the last piece of work (K1 fix round 1: the probe that followed the debug-CRT pass is gone). Held by `cancel_latency.rs`'s `dump_heaps` door over the full dump of the test process (release: run 0.7 ms, 32 asks, largest gap 0.15 ms warm and 0.34 ms cold, worst cancel 0.09 ms; cancelled from asks 1, 16 and 32 of 32), found rather than pinned: not in `cancel_asks.expected` | `Cancelled` |

`FunctionMapOptions` and `PointerTableOptions` have the same shape as
`ReadOptions` (`new()`, `with_cancel`, `cancel()`); `ReadOptions` is the one
options type of the readers whose only setting is the probe — a reader that
grows a setting of its own gets its own type then, beside this door.
Every new enum variant is on a `#[non_exhaustive]` enum, every new method
beside an unchanged one: **additive**, the baseline did not move.

**Measured (release, this host, 2026-09-25, after fix round 5; both feature
shapes — yours, `--no-default-features --features serde`, and the default
one with `parallel`; `cargo test --release -p rdex --test cancel_latency --
--nocapture --test-threads 1`).** Inputs: `mshtml.dll` (24 MB, System32 and
SysWOW64), `mscorlib.dll` (managed) and, as the Chromium image, Edge 153's
`msedge.dll` (348 MB — larger than the 187 MB FuncPEval `chrome.dll`, which
is not on this host); the dump doors on a full-memory dump of the test
process holding both, each measured cold (its first run on a fresh mapping
of the dump) and warm. The host was shared throughout: a virus scanner
(`MsMpEng`) and, for part of the runs, another session's compile holding
the processor at 100 %. "Largest gap" is the longest stretch between two
asks of a probe over the whole run, any thread; "cancels" are eight cancels
spread over a warm run, measured from the instant to the return, the
freeing of what was built included (it happens on the reaper thread, so it
is not in the figure).

**What the 100 ms is a bound on** (fix round 4, the controller's ruling).
Every gap and every cancel is reported twice: its wall-clock time and its
**CPU-backed part** — how much of it the work actually ran. The part is
the asking thread's own cycle count over the stretch in your shape (one
thread), and under `parallel` the whole process's for every stretch —
which bounds any one thread's from above and so can only read high (fix
round 5: a thread that asks on both sides of a rayon section waits in its
join meanwhile, so its own cycles would have excused a stall in a
worker). The clock is
`QueryThreadCycleTime` / `QueryProcessCycleTime`: ticks of the invariant
time-stamp counter while the thread (or process) is scheduled, at a fixed
rate — 2.49 GHz on this host, its nominal clock — so frequency scaling does
not move it; the rate is calibrated once per test binary by a 50 ms spin,
and forty calibrations on a loaded host spread 0.6 % (the re-review's
measurement). The ±10 % printed beside each figure is a conservative bound
on that calibration, not frequency scaling. A figure is capped at the
stretch it describes, so **a CPU part equal to the gap means the whole gap
was the code's own time** — never "possibly the host". The tests assert:

- the **CPU-backed part under 100 ms** — the code's own contribution;
- the **wall clock under 400 ms** whatever the CPU says, so a runaway wait
  (a lock, a sleep, a stall no cycle clock sees) still fails;
- a stretch over 100 ms on the wall clock whose CPU part is under 100 ms
  is printed and recorded by name as **HOST STARVATION** — the host did
  not run the thread. It is not a pass of the 100 ms wall-clock contract
  and not a failure of the code.

**So the contract you get is: a cancel returns within 100 ms of the
thread's own running time.** A starved host adds its own descheduling time
on top — a thread the scheduler does not run cannot return — and rdex
cannot bound that. Nor can it ask inside a read of the caller's own memory:
the §0 row of task X86-DUMP-BOUNDS gives the one such stretch measured over
100 ms, 209-305 ms once per process. **A limit of the rule** (fix round 5): time a thread
spends waiting on I/O the code itself caused is not CPU either, so it is
judged as starvation too — hard page faults on a dump that is not in the
file cache, a lock. A cold dump on slow storage can pass 100 ms by its I/O
and still be within the ruling; the test hosts read the dump from the file
cache, so that case is not measured here. Without `parallel` the gap on one thread is the work's
own and is judged the same way; with `parallel` the thread that asked
before a rayon section is the one that joins it, so its "largest on one
thread" is that join's wait, not a stretch without an ask, and only the
any-thread gap is judged there (R4).

Your shape (`default-features = false`, one thread):

| door | input | run | asks | largest gap (its CPU part) | cold run: largest gap (CPU) | cancels: worst (CPU) / median (count) |
|---|---|---|---|---|---|---|
| `FunctionMap::of_file_with` | SysWOW64/mshtml.dll | 302.7 ms | 15585 | 2.43 ms (1.54 CPU) | — | 0.90 ms (0.90 CPU) / 0.71 ms (8) |
| `FunctionMap::of_file_with` | mscorlib.dll | 63.7 ms | 54 | 35.11 ms (34.84 CPU) | — | 24.82 ms (CPU unknown) / 0.41 ms (7) |
| `FunctionMap::of_file_with` | msedge.dll | 9568.8 ms | 109181 | 9.24 ms (9.24 CPU) | — | 21.27 ms (21.27 CPU) / 5.63 ms (8) |
| `FunctionMap::of_file_with` | mshtml.dll | 568.2 ms | 7758 | 2.51 ms (2.51 CPU) | — | 1.12 ms (1.12 CPU) / 0.49 ms (8) |
| `FunctionMap::of_mapped_memory_with` | msedge.dll in a full dump | 8820.8 ms | 98200 | 11.87 ms (1.17 CPU) | 7807.9 ms: 10.51 ms (10.51 CPU) | 10.28 ms (10.28 CPU) / 7.15 ms (7) |
| `FunctionMap::of_mapped_memory_with` | mshtml.dll in a full dump | 526.8 ms | 6983 | 3.86 ms (3.86 CPU) | 525.8 ms: 3.10 ms (3.10 CPU) | 1.99 ms (1.99 CPU) / 1.26 ms (8) |
| `FunctionMap::of_parsed_with` | SysWOW64/mshtml.dll | 186.3 ms | 14655 | 1.13 ms (1.13 CPU) | — | 0.57 ms (0.57 CPU) / 0.53 ms (8) |
| `FunctionMap::of_parsed_with` | msedge.dll | 8622.1 ms | 96520 | 16.98 ms (16.98 CPU) | — | 15.33 ms (15.33 CPU) / 7.91 ms (8) |
| `FunctionMap::of_parsed_with` | mshtml.dll | 587.0 ms | 6863 | 3.20 ms (3.20 CPU) | — | 1.50 ms (1.50 CPU) / 1.13 ms (8) |
| `FunctionMap::of_with` | SysWOW64/mshtml.dll | 253.8 ms | 14655 | 2.69 ms (1.36 CPU) | — | 1.15 ms (1.15 CPU) / 0.53 ms (6) |
| `FunctionMap::of_with` | msedge.dll | 8626.8 ms | 96520 | 11.43 ms (11.43 CPU) | — | 10.34 ms (10.34 CPU) / 6.52 ms (8) |
| `FunctionMap::of_with` | mshtml.dll | 568.7 ms | 6863 | 4.12 ms (4.12 CPU) | — | 1.35 ms (1.35 CPU) / 1.05 ms (8) |
| `FunctionMap::of_with_type_recovery_with` | SysWOW64/mshtml.dll | 223.2 ms | 15562 | 1.23 ms (1.23 CPU) | — | 0.47 ms (0.47 CPU) / 0.42 ms (8) |
| `FunctionMap::of_with_type_recovery_with` | msedge.dll | 9595.8 ms | 108836 | 8.55 ms (8.55 CPU) | — | 15.22 ms (15.22 CPU) / 6.05 ms (8) |
| `FunctionMap::of_with_type_recovery_with` | mshtml.dll | 612.7 ms | 7729 | 2.86 ms (2.83 CPU) | — | 1.30 ms (1.30 CPU) / 1.00 ms (8) |
| `MinidumpLoader::hidden_modules_with` | a full dump | 10.1 ms | 1910 | 0.16 ms (0.16 CPU) | 115.3 ms: 0.29 ms (0.29 CPU) | 0.01 ms (0.01 CPU) / 0.01 ms (8) |
| `PeImage::from_mapped_memory_with` | msedge.dll in a full dump | 143.7 ms | 1680 | 0.29 ms (0.18 CPU) | 218.6 ms: 0.30 ms (0.21 CPU) | 0.14 ms (0.14 CPU) / 0.04 ms (7) |
| `PeImage::from_mapped_memory_with` | mshtml.dll in a full dump | 9.5 ms | 120 | 0.20 ms (0.20 CPU) | 15.6 ms: 0.28 ms (0.24 CPU) | 0.14 ms (0.14 CPU) / 0.09 ms (8) |
| `pe_anomalies::read_pe_anomalies_with` | SysWOW64/mshtml.dll | 9.0 ms | 10 | 2.82 ms (2.82 CPU) | — | 1.94 ms (1.94 CPU) / 1.03 ms (8) |
| `pe_anomalies::read_pe_anomalies_with` | mscorlib.dll | 3.1 ms | 3 | 2.31 ms (2.31 CPU) | — | 1.93 ms (1.93 CPU) / 0.79 ms (8) |
| `pe_anomalies::read_pe_anomalies_with` | msedge.dll | 164.8 ms | 95 | 3.86 ms (3.86 CPU) | — | 1.68 ms (1.68 CPU) / 1.12 ms (7) |
| `pe_anomalies::read_pe_anomalies_with` | mshtml.dll | 13.2 ms | 13 | 4.30 ms (4.30 CPU) | — | 3.08 ms (3.08 CPU) / 0.61 ms (8) |
| `pe_identity::authentihash_with (SHA-256)` | SysWOW64/mshtml.dll | 10.8 ms | 13 | 2.41 ms (2.41 CPU) | — | 2.35 ms (2.35 CPU) / 1.02 ms (8) |
| `pe_identity::authentihash_with (SHA-256)` | mscorlib.dll | 3.0 ms | 6 | 2.22 ms (2.22 CPU) | — | 2.11 ms (2.11 CPU) / 1.04 ms (8) |
| `pe_identity::authentihash_with (SHA-256)` | msedge.dll | 194.8 ms | 98 | 2.55 ms (2.55 CPU) | — | 2.96 ms (2.96 CPU) / 1.25 ms (8) |
| `pe_identity::authentihash_with (SHA-256)` | mshtml.dll | 13.5 ms | 16 | 2.33 ms (2.33 CPU) | — | 1.99 ms (1.99 CPU) / 1.01 ms (8) |
| `pe_image::checksum_matches_with` | SysWOW64/mshtml.dll | 9.7 ms | 18 | 0.57 ms (0.57 CPU) | — | 0.54 ms (0.54 CPU) / 0.45 ms (8) |
| `pe_image::checksum_matches_with` | mscorlib.dll | 2.8 ms | 6 | 0.58 ms (0.58 CPU) | — | 0.50 ms (0.50 CPU) / 0.31 ms (8) |
| `pe_image::checksum_matches_with` | msedge.dll | 178.9 ms | 333 | 0.77 ms (0.77 CPU) | — | 0.53 ms (0.53 CPU) / 0.31 ms (8) |
| `pe_image::checksum_matches_with` | mshtml.dll | 13.1 ms | 23 | 0.68 ms (0.68 CPU) | — | 0.40 ms (0.40 CPU) / 0.32 ms (8) |
| `pe_imports_rebuild::find_iat_candidates_with` | msedge.dll in a full dump | 85.4 ms | 5341 | 0.59 ms (0.59 CPU) | 185.4 ms: 0.61 ms (0.61 CPU) | 0.16 ms (0.16 CPU) / 0.03 ms (8) |
| `pe_imports_rebuild::find_iat_candidates_with` | mshtml.dll in a full dump | 18.4 ms | 371 | 8.63 ms (8.63 CPU) | 26.6 ms: 8.97 ms (8.97 CPU) | 7.85 ms (7.85 CPU) / 1.63 ms (8) |
| `pe_seeds::cxx_seeds_from_parsed_with` | msedge.dll | 207.6 ms | 15566 | 2.90 ms (2.90 CPU) | — | 0.52 ms (0.52 CPU) / 0.46 ms (8) |
| `pe_seeds::cxx_seeds_from_parsed_with` | mshtml.dll | 14.6 ms | 958 | 0.24 ms (0.24 CPU) | — | 0.01 ms (0.01 CPU) / 0.01 ms (7) |
| `pe_seeds::scope_seeds_from_parsed_with` | msedge.dll | 222.8 ms | 15566 | 2.87 ms (2.87 CPU) | — | 0.46 ms (0.46 CPU) / 0.43 ms (8) |
| `pe_seeds::scope_seeds_from_parsed_with` | mshtml.dll | 14.3 ms | 958 | 0.15 ms (0.15 CPU) | — | 0.13 ms (0.13 CPU) / 0.02 ms (8) |
| `pe_seh::read_pe_seh_targets_with_options` | msedge.dll | 554.9 ms | 33081 | 8.46 ms (8.46 CPU) | — | 9.18 ms (9.18 CPU) / 0.84 ms (8) |
| `pe_seh::read_pe_seh_targets_with_options` | mshtml.dll | 30.0 ms | 2037 | 0.51 ms (0.51 CPU) | — | 0.18 ms (0.18 CPU) / 0.13 ms (8) |
| `pointer_tables_from_memory_with` | msedge.dll in a full dump | 11493.6 ms | 118861 | 8.94 ms (8.94 CPU) | 11136.5 ms: 9.76 ms (9.76 CPU) | 9.29 ms (9.29 CPU) / 6.13 ms (8) |
| `pointer_tables_from_memory_with` | mshtml.dll in a full dump | 682.6 ms | 16504 | 4.47 ms (4.47 CPU) | 700.7 ms: 3.50 ms (3.50 CPU) | 1.42 ms (1.42 CPU) / 0.61 ms (8) |
| `pointer_tables_from_parsed_with (no functions)` | SysWOW64/mshtml.dll | 68.5 ms | 1870 | 1.16 ms (1.16 CPU) | — | 0.57 ms (0.57 CPU) / 0.46 ms (8) |
| `pointer_tables_from_parsed_with (no functions)` | msedge.dll | 11596.1 ms | 136151 | 6.78 ms (6.78 CPU) | — | 32.82 ms (32.82 CPU) / 8.52 ms (8) |
| `pointer_tables_from_parsed_with (no functions)` | mshtml.dll | 792.8 ms | 17610 | 2.59 ms (2.59 CPU) | — | 6.16 ms (6.16 CPU) / 0.90 ms (8) |
| `pointer_tables_from_parsed_with (the .pdata functions)` | SysWOW64/mshtml.dll | 78.7 ms | 1870 | 1.28 ms (1.28 CPU) | — | 0.81 ms (0.81 CPU) / 0.54 ms (8) |
| `pointer_tables_from_parsed_with (the .pdata functions)` | msedge.dll | 11102.6 ms | 115859 | 8.39 ms (8.39 CPU) | — | 10.38 ms (10.38 CPU) / 6.04 ms (8) |
| `pointer_tables_from_parsed_with (the .pdata functions)` | mshtml.dll | 676.6 ms | 16305 | 2.33 ms (2.33 CPU) | — | 2.67 ms (2.67 CPU) / 1.06 ms (8) |
| `rtti::recover_types_from_memory_with` | msedge.dll in a full dump | 2359.2 ms | 15259 | 7.80 ms (7.80 CPU) | 2604.0 ms: 8.16 ms (8.16 CPU) | 20.38 ms (20.38 CPU) / 2.16 ms (8) |
| `rtti::recover_types_from_memory_with` | mshtml.dll in a full dump | 102.0 ms | 1074 | 3.87 ms (3.87 CPU) | 114.0 ms: 5.04 ms (5.04 CPU) | 7.01 ms (7.01 CPU) / 0.67 ms (8) |
| `rtti::recover_types_with` | SysWOW64/mshtml.dll | 64.2 ms | 906 | 1.28 ms (1.28 CPU) | — | 0.50 ms (0.50 CPU) / 0.41 ms (8) |
| `rtti::recover_types_with` | msedge.dll | 2245.0 ms | 12256 | 6.99 ms (6.99 CPU) | — | 2.81 ms (2.81 CPU) / 2.34 ms (8) |
| `rtti::recover_types_with` | mshtml.dll | 87.5 ms | 865 | 2.42 ms (2.42 CPU) | — | 6.85 ms (6.85 CPU) / 0.67 ms (8) |

The default shape (`parallel`, rayon's pool; every CPU part is the process's, fix round 5):

| door | input | run | asks | largest gap (its CPU part) | cold run: largest gap (CPU) | cancels: worst (CPU) / median (count) |
|---|---|---|---|---|---|---|
| `FunctionMap::of_file_with` | SysWOW64/mshtml.dll | 248.6 ms | 15585 | 1.30 ms (1.30 CPU) | — | 0.52 ms (0.52 CPU) / 0.44 ms (8) |
| `FunctionMap::of_file_with` | mscorlib.dll | 36.4 ms | 54 | 13.89 ms (13.87 CPU) | — | 9.34 ms (CPU unknown) / 1.33 ms (6) |
| `FunctionMap::of_file_with` | msedge.dll | 10202.1 ms | 109181 | 18.68 ms (0.37 CPU) | — | 8.44 ms (8.44 CPU) / 5.33 ms (8) |
| `FunctionMap::of_file_with` | mshtml.dll | 625.7 ms | 7758 | 3.13 ms (3.13 CPU) | — | 2.08 ms (2.08 CPU) / 0.68 ms (8) |
| `FunctionMap::of_mapped_memory_with` | msedge.dll in a full dump | 7789.1 ms | 98200 | 9.79 ms (9.79 CPU) | 8427.2 ms: 12.30 ms (12.21 CPU) | 10.70 ms (10.70 CPU) / 7.03 ms (8) |
| `FunctionMap::of_mapped_memory_with` | mshtml.dll in a full dump | 714.1 ms | 6983 | 4.36 ms (4.28 CPU) | 960.4 ms: 5.67 ms (5.64 CPU) | 1.84 ms (1.84 CPU) / 0.66 ms (7) |
| `FunctionMap::of_parsed_with` | SysWOW64/mshtml.dll | 162.8 ms | 14655 | 0.92 ms (0.92 CPU) | — | 0.52 ms (0.52 CPU) / 0.42 ms (8) |
| `FunctionMap::of_parsed_with` | msedge.dll | 8992.2 ms | 96520 | 8.90 ms (8.89 CPU) | — | 8.45 ms (8.45 CPU) / 3.91 ms (7) |
| `FunctionMap::of_parsed_with` | mshtml.dll | 515.3 ms | 6863 | 3.76 ms (3.76 CPU) | — | 1.57 ms (1.57 CPU) / 0.88 ms (8) |
| `FunctionMap::of_with` | SysWOW64/mshtml.dll | 172.4 ms | 14655 | 1.11 ms (1.11 CPU) | — | 0.54 ms (0.54 CPU) / 0.45 ms (8) |
| `FunctionMap::of_with` | msedge.dll | 7426.4 ms | 96520 | 8.90 ms (8.90 CPU) | — | 8.08 ms (8.08 CPU) / 5.90 ms (8) |
| `FunctionMap::of_with` | mshtml.dll | 483.4 ms | 6863 | 2.89 ms (2.89 CPU) | — | 1.91 ms (1.91 CPU) / 1.04 ms (8) |
| `FunctionMap::of_with_type_recovery_with` | SysWOW64/mshtml.dll | 220.0 ms | 15562 | 1.52 ms (1.52 CPU) | — | 0.46 ms (0.46 CPU) / 0.40 ms (8) |
| `FunctionMap::of_with_type_recovery_with` | msedge.dll | 9307.4 ms | 108836 | 14.64 ms (1.60 CPU) | — | 25.75 ms (25.75 CPU) / 5.74 ms (8) |
| `FunctionMap::of_with_type_recovery_with` | mshtml.dll | 559.7 ms | 7729 | 2.52 ms (2.52 CPU) | — | 6.21 ms (6.21 CPU) / 1.36 ms (8) |
| `MinidumpLoader::hidden_modules_with` | a full dump | 6.4 ms | 1910 | 0.22 ms (0.22 CPU) | 85.4 ms: 0.22 ms (0.22 CPU) | 0.09 ms (0.09 CPU) / 0.06 ms (8) |
| `PeImage::from_mapped_memory_with` | msedge.dll in a full dump | 128.7 ms | 1680 | 0.21 ms (0.19 CPU) | 199.9 ms: 0.25 ms (0.21 CPU) | 0.22 ms (0.22 CPU) / 0.14 ms (8) |
| `PeImage::from_mapped_memory_with` | mshtml.dll in a full dump | 9.4 ms | 120 | 0.17 ms (0.17 CPU) | 14.8 ms: 0.20 ms (0.20 CPU) | 0.13 ms (0.13 CPU) / 0.03 ms (7) |
| `pe_anomalies::read_pe_anomalies_with` | SysWOW64/mshtml.dll | 7.3 ms | 10 | 2.54 ms (2.54 CPU) | — | 2.03 ms (2.03 CPU) / 1.17 ms (8) |
| `pe_anomalies::read_pe_anomalies_with` | mscorlib.dll | 2.7 ms | 3 | 1.97 ms (1.97 CPU) | — | 1.72 ms (1.72 CPU) / 1.39 ms (6) |
| `pe_anomalies::read_pe_anomalies_with` | msedge.dll | 98.8 ms | 95 | 1.90 ms (1.89 CPU) | — | 2.90 ms (2.90 CPU) / 0.83 ms (8) |
| `pe_anomalies::read_pe_anomalies_with` | mshtml.dll | 6.9 ms | 13 | 1.65 ms (1.65 CPU) | — | 3.32 ms (3.32 CPU) / 1.59 ms (8) |
| `pe_identity::authentihash_with (SHA-256)` | SysWOW64/mshtml.dll | 10.3 ms | 13 | 2.34 ms (2.33 CPU) | — | 1.32 ms (1.32 CPU) / 0.97 ms (8) |
| `pe_identity::authentihash_with (SHA-256)` | mscorlib.dll | 2.9 ms | 6 | 2.25 ms (2.24 CPU) | — | 2.01 ms (2.01 CPU) / 1.01 ms (8) |
| `pe_identity::authentihash_with (SHA-256)` | msedge.dll | 187.3 ms | 98 | 3.40 ms (3.40 CPU) | — | 2.09 ms (2.09 CPU) / 1.21 ms (8) |
| `pe_identity::authentihash_with (SHA-256)` | mshtml.dll | 13.5 ms | 16 | 2.47 ms (2.47 CPU) | — | 1.39 ms (1.39 CPU) / 1.15 ms (8) |
| `pe_image::checksum_matches_with` | SysWOW64/mshtml.dll | 9.4 ms | 18 | 0.62 ms (0.54 CPU) | — | 0.56 ms (0.56 CPU) / 0.52 ms (8) |
| `pe_image::checksum_matches_with` | mscorlib.dll | 2.7 ms | 6 | 0.53 ms (0.53 CPU) | — | 0.42 ms (0.42 CPU) / 0.38 ms (8) |
| `pe_image::checksum_matches_with` | msedge.dll | 177.3 ms | 333 | 0.72 ms (0.70 CPU) | — | 0.42 ms (0.42 CPU) / 0.28 ms (8) |
| `pe_image::checksum_matches_with` | mshtml.dll | 12.2 ms | 23 | 0.63 ms (0.63 CPU) | — | 0.43 ms (0.43 CPU) / 0.32 ms (8) |
| `pe_imports_rebuild::find_iat_candidates_with` | msedge.dll in a full dump | 89.3 ms | 5341 | 0.60 ms (0.60 CPU) | 186.7 ms: 0.60 ms (0.60 CPU) | 0.08 ms (0.08 CPU) / 0.03 ms (8) |
| `pe_imports_rebuild::find_iat_candidates_with` | mshtml.dll in a full dump | 13.1 ms | 371 | 2.90 ms (2.90 CPU) | 21.8 ms: 3.42 ms (3.42 CPU) | 2.37 ms (2.37 CPU) / 0.07 ms (7) |
| `pe_seeds::cxx_seeds_from_parsed_with` | msedge.dll | 208.0 ms | 15566 | 2.70 ms (2.70 CPU) | — | 0.45 ms (0.45 CPU) / 0.42 ms (8) |
| `pe_seeds::cxx_seeds_from_parsed_with` | mshtml.dll | 15.3 ms | 958 | 0.16 ms (0.16 CPU) | — | 0.02 ms (0.02 CPU) / 0.01 ms (7) |
| `pe_seeds::scope_seeds_from_parsed_with` | msedge.dll | 205.1 ms | 15566 | 2.66 ms (2.66 CPU) | — | 0.42 ms (0.42 CPU) / 0.40 ms (8) |
| `pe_seeds::scope_seeds_from_parsed_with` | mshtml.dll | 13.9 ms | 958 | 0.14 ms (0.14 CPU) | — | 0.05 ms (0.05 CPU) / 0.02 ms (8) |
| `pe_seh::read_pe_seh_targets_with_options` | msedge.dll | 502.7 ms | 33081 | 7.52 ms (7.52 CPU) | — | 9.42 ms (9.42 CPU) / 2.43 ms (8) |
| `pe_seh::read_pe_seh_targets_with_options` | mshtml.dll | 29.7 ms | 2037 | 0.48 ms (0.48 CPU) | — | 0.19 ms (0.19 CPU) / 0.10 ms (8) |
| `pointer_tables_from_memory_with` | msedge.dll in a full dump | 10125.5 ms | 118861 | 8.10 ms (8.10 CPU) | 10367.6 ms: 9.23 ms (2.39 CPU) | 9.40 ms (9.40 CPU) / 5.97 ms (8) |
| `pointer_tables_from_memory_with` | mshtml.dll in a full dump | 652.0 ms | 16504 | 3.30 ms (3.30 CPU) | 661.3 ms: 3.27 ms (3.27 CPU) | 1.29 ms (1.29 CPU) / 0.36 ms (8) |
| `pointer_tables_from_parsed_with (no functions)` | SysWOW64/mshtml.dll | 66.9 ms | 1870 | 1.21 ms (1.21 CPU) | — | 0.33 ms (0.33 CPU) / 0.20 ms (8) |
| `pointer_tables_from_parsed_with (no functions)` | msedge.dll | 10396.3 ms | 136151 | 6.32 ms (6.25 CPU) | — | 10.93 ms (10.93 CPU) / 6.15 ms (8) |
| `pointer_tables_from_parsed_with (no functions)` | mshtml.dll | 730.6 ms | 17610 | 2.76 ms (2.76 CPU) | — | 2.51 ms (2.51 CPU) / 0.97 ms (8) |
| `pointer_tables_from_parsed_with (the .pdata functions)` | SysWOW64/mshtml.dll | 85.8 ms | 1870 | 1.46 ms (1.46 CPU) | — | 0.38 ms (0.38 CPU) / 0.33 ms (8) |
| `pointer_tables_from_parsed_with (the .pdata functions)` | msedge.dll | 9944.4 ms | 115859 | 8.06 ms (8.06 CPU) | — | 10.88 ms (10.88 CPU) / 5.79 ms (8) |
| `pointer_tables_from_parsed_with (the .pdata functions)` | mshtml.dll | 673.3 ms | 16305 | 2.58 ms (2.58 CPU) | — | 7.18 ms (7.18 CPU) / 0.94 ms (8) |
| `rtti::recover_types_from_memory_with` | msedge.dll in a full dump | 2096.3 ms | 15259 | 8.35 ms (8.35 CPU) | 2484.9 ms: 7.90 ms (7.90 CPU) | 1.76 ms (1.76 CPU) / 1.47 ms (8) |
| `rtti::recover_types_from_memory_with` | mshtml.dll in a full dump | 92.1 ms | 1074 | 3.30 ms (3.30 CPU) | 96.7 ms: 3.45 ms (3.45 CPU) | 6.85 ms (6.85 CPU) / 0.22 ms (8) |
| `rtti::recover_types_with` | SysWOW64/mshtml.dll | 58.8 ms | 906 | 1.24 ms (1.24 CPU) | — | 0.29 ms (0.29 CPU) / 0.23 ms (8) |
| `rtti::recover_types_with` | msedge.dll | 1945.4 ms | 12256 | 6.16 ms (6.16 CPU) | — | 1.78 ms (1.78 CPU) / 1.62 ms (8) |
| `rtti::recover_types_with` | mshtml.dll | 76.4 ms | 865 | 2.58 ms (2.58 CPU) | — | 6.89 ms (6.89 CPU) / 0.27 ms (8) |

Over every door and input, **both shapes green** (49 passed each, 3
ignored instruments), the same code, the same test file:

| shape | largest gap, wall clock (its CPU part), where | largest CPU-backed gap | worst cancel, wall clock (CPU part) | host starvation |
|---|---|---|---|---|
| yours (`default-features = false`) | **35.1 ms (34.8 ms CPU)**, `FunctionMap::of_file_with` on `mscorlib.dll`: from the call to its first ask (`function_map.rs:2477`), the CLR metadata read (`read_metadata`, `function_map.rs:2473`) in one piece, cold (12–18 ms in other runs) | the same stretch | **32.8 ms (32.8 ms CPU)**, `pointer_tables_from_parsed_with (no functions)` on `msedge.dll`, one cancel of eight (median 8.5 ms) | none |
| default (`parallel`; every CPU part the process's) | **18.7 ms (0.4 ms CPU)**, `FunctionMap::of_file_with` on `msedge.dll`: the whole process was off the processor, the host | **13.9 ms (13.9 ms CPU)**, the `mscorlib.dll` metadata read above | **25.8 ms (25.8 ms CPU)**, `FunctionMap::of_with_type_recovery_with` on `msedge.dll`, one of eight (median 5.7 ms) | none |

**The pointer tables (fix round 4, N1).** The re-review located three
stretches of `pointer_tables/scan.rs` that never asked, by a backtrace at
the two asks bounding each large gap: the `reserve` of the entry set and
the boundary list before the call inserts (70.9–144.5 ms), the same on the
`.pdata` path (50–64 ms, then 60.5 ms for one stride of inserts), and the
Guard CF loop (36–121.7 ms). The entry set is now a sorted, de-duplicated
`Vec` built once from chunked lists (`cancel::Chunked`: pushes never move an
element), laid out, sorted and de-duplicated under the checkpoint, and the
Guard CF table is read and pushed with the probe asked every 1,024 entries;
the call list, the chain map, the uncovered-code pass, the Guard CF set of
the module view and the two dump buffers a scan is done with were the next
stretches the same technique found (each argued in the task R8 report). The
result is the same, digest for digest, on `mshtml.dll` (System32 and
SysWOW64) and `msedge.dll`, both branches, both shapes. On `msedge.dll` the
pointer-table doors now read, in your shape, largest gaps of 6.8 ms (no
functions, was 69.3), 8.4 ms (the `.pdata` functions, was 39.3) and 8.9 ms
warm / 9.8 ms cold (the dump, was 45.7), all of it CPU; worst cancels 32.8,
10.4 and 9.3 ms. In the default shape 6.3, 8.1 and 8.1 / 9.2 ms, cancels
10.9, 10.9 and 9.4 ms.

**The data map's three doors (task K3h-d, 2026-10-10, the default shape,
release, over K3h-f's commit 5b `6e590593` and the K3 merge `8d7f50b5`;
`cargo test --release -p rdex --test cancel_latency data_map_of_ -- --include-ignored --nocapture --test-threads 1`,
host idle but for this run):** all six tests pass; every gap and cancel
is under 100 ms, the largest gap 57.6 ms and the worst cancel 56.8 ms.

| door | input | run | asks | largest gap (its CPU part) | cold run: largest gap (CPU) | cancels: worst (CPU) / median (count) |
|---|---|---|---|---|---|---|
| `data_map::data_map` | SysWOW64/mshtml.dll | 1061.6 ms | 21479 | 7.74 ms (7.73 CPU) | — | 3.94 ms (3.94 CPU) / 1.57 ms (8) |
| `data_map::data_map` | msedge.dll | 61943.2 ms | 302919 | 57.57 ms (57.20 CPU) | — | 29.33 ms (24.15 CPU) / 12.06 ms (4) |
| `data_map::data_map` | mshtml.dll | 1867.1 ms | 30241 | 4.71 ms (4.71 CPU) | — | 1.82 ms (1.82 CPU) / 0.66 ms (8) |
| `data_map::data_map_of_dump_module` | msedge.dll in a full dump | 193038.8 ms | 31021646 | 37.52 ms (37.52 CPU) | 198505.0 ms: 42.86 ms (42.86 CPU) | 56.80 ms (50.85 CPU) / 32.12 ms (8) |
| `data_map::data_map_of_dump_module` | mshtml.dll in a full dump | 32791.8 ms | 5508381 | 7.23 ms (7.23 CPU) | 29589.5 ms: 20.72 ms (17.71 CPU) | 3.12 ms (3.12 CPU) / 2.99 ms (8) |
| `data_map::data_map_of_memory` | msedge.dll in a full dump | 30732.6 ms | 309763 | 31.67 ms (31.67 CPU) | 31433.7 ms: 41.09 ms (41.09 CPU) | 10.38 ms (10.38 CPU) / 5.63 ms (8) |
| `data_map::data_map_of_memory` | mshtml.dll in a full dump | 1981.0 ms | 30404 | 5.02 ms (5.00 CPU) | 1992.2 ms: 4.88 ms (4.88 CPU) | 1.16 ms (1.16 CPU) / 1.01 ms (8) |

The file door's cancels on `msedge.dll` are four: the other four instants
fell after its run had finished.

**Where a gap is, not only how long** — `cargo test --release -p rdex
--test cancel_latency -- --ignored --nocapture where_the_largest_gaps_are`
with `RDEX_CANCEL_WHERE=<door substring>` runs a door once with a probe that
captures a backtrace at every ask and prints the largest gaps with the
`rdex/src` lines of both asks that bound each, and its CPU part;
`RDEX_CANCEL_WHERE_TALLY=1` also counts the asks per site. That is how every
location above was found.

These are the largest gaps of one warm run and one cold run, not a bound:
a stretch the host imposes is in them, and a stretch no run happened to hit
is not; the latency tests fail when a CPU-backed part passes 100 ms or a
wall-clock one passes 400 ms, naming the door, the input, where in the run
the stretch ended and both figures.

**What was added to the doors without options** (the F10 question: every
old door now runs the cancellable body on a checkpoint without a probe, a
counted decrement per iteration and the extra passes): measured on `mshtml.dll` (F10, fix round 2): the same bench program built once against base `4f8b32d` and once against the wr8 tip, in two target directories from one `Cargo.lock`, run interleaved three times, seven builds each, median per run — `FunctionMap::of` base 892.6 / 840.7 / 822.2 ms against tip 837.9 / 864.3 / 962.9 ms (medians of medians +2.8 %; fastest single runs 659.0 against 695.9 ms, +5.6 %), `pointer_tables_from_parsed` base 1179.9 / 1045.7 / 1254.9 ms against tip 1206.9 / 1215.1 / 1374.5 ms (+3.0 %; fastest 811.6 against 929.2 ms, +14 %). On this host — a virus scanner at full load, seven builds of one door spreading 30–40 % within a round — that is inside the noise for the function map and at its edge for the pointer tables, whose decode now pays one subtraction per instruction and one per table entry (`Code::decode`, `analyse`) on the plain door too: a few per cent at most by construction, not resolvable here. The bench (`<benchmark-base>`, `<benchmark-tip>`, same source) is what an idle host re-runs to settle it; it is not a gate. **Settled on an idle host** (2026-09-25, the controller; closes F10 and fix round 3's R5): the doors without options cost nothing measurable after R8. `mshtml.dll`, base `4f8b32d` against `47670c3`, four alternated rounds of nine runs, ranges of the per-round medians: `FunctionMap::of` default shape 423.4–468.9 → 413.3–422.0 ms, your shape 422.8–426.5 → 416.4–420.7 ms; `pointer_tables_from_parsed` default 540.1–592.8 → 524.7–533.7 ms, your shape 534.4–540.1 → 533.6–536.0 ms.

**The probe's cost:** a probe that never says `true`, against no probe, over the same `FunctionMap::of_parsed` build of `mshtml.dll` (423 ms, 21,734 asks), fastest of fifteen interleaved rounds each: **+0.02 %, −0.07 %, +0.17 %, +0.60 %** in four runs of the test alone; inside the whole suite with nine rounds it read +0.73 % once and +1.62 % once, which is why the test takes fifteen (the host was not idle). By construction each ask is one atomic load and one indirect call, about 2 ns, 21,734 of them: 0.01 % of the build — the measured spread is the host, not the probe. `a_never_cancelling_probe_costs_under_one_percent` holds it under 1 %.

**Not covered, and why.** Readers measured under 100 ms on every input above
(the rest of the PE readers, the minidump loader, captured regions, call
stacks, `rebuild_imports_from_memory`, a managed image's map — 74 ms for
`System.Private.CoreLib.dll`, all of it covered anyway inside
`of_file_with`). `PeSymbolizer`: its first resolve in a module builds that
module's map and reads its PDB (15 s for `msedge.dll`); the map is now
cancellable through the doors above, but the `Symbolizer` trait's answer has
no refusal to carry a cancel, and the PDB reader is the `pdb` crate's — you
do not call it (an open item, STATUS row 48: a trait break carrying a
refusal, or a pre-warm door, is the owner's decision). The emulator (`remu64`): its runs stop through `count`,
`until` and hooks, and through the H2-E budget later. `vsig::Matcher`
(the signature database) does not exist yet and **gets cancellation at
birth**: its options take a `CancelProbe` from the first commit.


### HOST-26300 local twin-record hygiene (2026-11-09)

The corpus twin reader loads `profile-cohort.tsv`, `unavailable-twins.tsv`, and
`verified-twins.tsv` at run time under `RDEX_DUMP_FOLDER_RECORDS`, alongside the
taxonomy and parity records. These are dump-derived local inputs, never tracked
or embedded in test code. Their contents, parsing, scope, and floors are unchanged.
An absent/unread record names the file and fails under
`RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1`; otherwise the corpus follows its existing skip
policy. The gate's local-record digest covers all three files.

### CoW backing contract: coupled bytes and permissions

`MemoryTrait::materialize_run(addr, dst)` is the copy-on-write backing door.
It returns `MaterializedRun`: `Unsupported`, an `Unmapped` prefix, or a
`Mapped` prefix with exact permissions. Prefix lengths are nonzero and must
fit `dst`; a mapped success supplies readable bytes and their permissions
from the **same selected source**. A hole is not a mapped `Permission::NONE`
range, nor permission to fabricate zero bytes.

`CowMemory` prepares a page privately before publishing its runs. A failed
selected-provider read publishes none of that page. Ordinary guest writes
still validate WRITE on the resulting overlay; `write_code` retains its
explicit permission-bypassing loader/debugger contract. `permission_span`
is a separate metadata hint, not a substitute for the provider's byte read.

The bundled Owned, nested CoW, minidump, PE image, snapshot and remote-memory
backings implement this door, as do the transparent Box/Rc/Arc adapters.
Snapshot materialization pins one selected source. If captured data is lost
after selection, it refuses that operation rather than combining file bytes
with captured permissions. A new request can independently select the
existing accepted file fallback. This does not pin a view forever or change
the ordinary read/fallback policy. Restored bytes retain their documented
captured-permission policy.

**Custom backing migration.** The default method returns `Unsupported`.
Adding the method is source-compatible, but a custom backing that formerly
worked beneath CoW must opt in before an operation requiring a page copy
can succeed. Ordinary reads remain available. Unsupported or malformed
materialization is a diagnostic `EmulatorError::InternalError`, not a guest
page fault to repair, and not budget exhaustion. Do not retry it as missing
guest memory. A transparent wrapper can forward the capability only when
that preserves its own read/refusal policy; a wrapper with extra read policy
must enforce it in the coupled operation too. Do not implement this by
separate permission/read queries over a changing source, or by bypassing a
fallible reader with a borrowed slice.

This contract is not a claim that all ISA, budget or Windows models are
complete, that performance has been re-measured, or that an actual VectRE
consumer smoke has passed. Those are separate readiness checkpoints.

### Scalar SSE2: API state versus guest-visible MXCSR (Windows x64)

On the eight fixed binary64 MULSD/DIVSD rows in
`remu64/tests/peer_receipt/simd-state.tsv`, the external Remu64 client and a
native SSE2 oracle agreed on the numerical result and exception flags in all
eight. A second Remu64 run initialized MXCSR with a guest LDMXCSR and saved
it using STMXCSR into a sentinel-filled destination: all eight stores matched.

With the pinned Windows x64 Unicorn 2.1.4 wheel, **1/8** rows matched the full
compared state (`exact_tiny`). On seven, MXCSR retained its input instead of
acquiring the status bits seen on this CPU. This difference was visible both
through the register API and in memory written by the guest STMXCSR. Two of
those seven, `flush_exact` and `flush_tiny_before_round`, also differed in the
low binary64 result. For example, the first produced negative zero on Remu64
and the native CPU, but a negative subnormal on this Unicorn build. This
matters to a client that resumes a computation and reads its exception flags
or branches on a subsequent computation using that result.

Replay offline (standard Python; no Unicorn import needed for comparison):

```text
python remu64/tests/peer_receipt/simd_peer.py --compare docs/evidence/unicorn-2.1.4-win64/sse2-register.json
python remu64/tests/peer_receipt/simd_peer.py --compare docs/evidence/unicorn-2.1.4-win64/sse2-guest.json
cargo +stable test --offline --locked --manifest-path examples/remu64-downstream/Cargo.toml --test peer_state fp_state_rows:: -- --show-output
```

Replay exit 1 means a **measured difference**, 0 means complete agreement,
and 2 means invalid evidence. To remeasure from the pinned Windows x64 wheel
use the same Python script with `--collect --access register` or
`--collect --access guest`; its output is a new receipt. The guest profile
takes the snapshot at the end of the arithmetic instruction, then checks
the separately stored status. The historical four-row debug-CRT scalar report
is independent. These cases do not establish speed, all-ISA accuracy or
release acceptance; no row was timed.

### Raw data hooks and a resumed cross-page loop (Windows x64)

For a client that needs the **bytes actually read**, Remu64 emits a post-read
callback distinct from the read attempt. On the pinned Unicorn 2.1.4 Windows
x64 wheel, registering `UC_HOOK_MEM_READ_AFTER` for this x86-64 client returned
`UC_ERR_ARG` (15). Re-reading memory at the earlier attempt is not equivalent
and is not counted as a post-read.

The fixture copies 32 transformed dwords across page boundaries in 256 guest
instructions. In the split schedules the client stops after the first store,
changes which hooks are active, and resumes from the returned RIP without
resetting the engine. On both Windows host widths, Remu64 gave the same reports
for owned and copy-on-write memory. With the pinned x64 peer:

| Data hooks | Remu64 required events | Unicorn observed | Full callback equivalence |
|---|---:|---:|---|
| Off | 0 | 0 | Yes, on this fixture |
| Throughout | 96 | 64 | No post-read |
| First 3 instructions only | 3 | 2 | No post-read |
| After the first 3 instructions | 93 | 62 | No post-read |

For events both engines supplied, order, address, access size and write values
matched. All schedules matched on final GPRs, RIP, flags and page contents.
Both split schedules also matched on those fields at the pause (RIP 0x1006).
This is not a timing result. Do not compare performance for the three schedules
that require a callback the peer cannot supply.

To see the split state from a checkout, use
`cargo +stable run --locked --offline --manifest-path examples/remu64-downstream/Cargo.toml --example memory_hooks -- --pause-state`.
The default output is unchanged. Replay the recorded comparison without Unicorn:

```powershell
$e = 'docs/evidence/unicorn-2.1.4-win64'
python -B remu64/tests/peer_receipt/memory_hooks.py --compare "$e/memory-hooks-peer.json" --remu "$e/memory-hooks-remu.jsonl"
```

Exit 1 means at least one complete contract differs or is unavailable; exit 2
means invalid inputs. To repeat acquisition use the pinned Windows x64 Python
environment and `memory_hooks.py --collect`. The peer's refused registration and
raw events remain in the receipt; no callback is synthesized.

**Fixed comparison set before timing.** Run
`python -B remu64/tests/peer_receipt/comparison_matrix.py` from a clean checkout.
The replay verifies the eight published input/output files and invokes each
family's state comparison without loading Unicorn. It classifies 31 named
contracts: six arithmetic benchmark shapes (two consecutive starts each),
five inputs to one compiled function, eight SSE2 inputs under two access
methods, and four hook schedules. These are not 31 independent programs.

Fourteen contracts match on their specified fields, fourteen SSE2 contracts
differ, and three cannot supply the required post-read hook. Only a matching
contract is a candidate for a *separately validated* timing setup. The replay
neither times nor authorizes a ratio; any profile outside the fixed set
(in particular Windows modeling or trace serialization) has no timing result.

**Same-process native qualification (Windows x64, clock off).** In the trusted
Python environment containing the pinned Unicorn 2.1.4 Windows x64 wheel, run:

```text
cargo +stable xtask host-lock -- python -E -s -B remu64/tests/peer_receipt/paired_worker.py --rehearse
```

The driver builds the checkout's opt-in `paired_shapes` release DLL using
locked, offline Cargo. It checks both loaded module paths and hashes. Python
sets up both engines and calls their native start functions directly with the
same begin, end, timeout and instruction count. The Remu64 entry has a small
fixed-fixture argument check and a thread-local lookup; comparison of these
calls is a **public-call** comparison, not an isolated interpreter-loop result.
This test-only DLL is not a public Remu64 ABI and is not in the integration kit.

Six frozen arithmetic shapes run in both execution orders. Each engine gets
two consecutive starts without resetting registers or memory. Initial state
and both results must agree with the pinned witness: all GPRs, RIP, flags,
mapped bytes (including padding) and access rights. The Remu64 charged
instruction count is also read from the engine. A fresh context is used for
the next pair. With `--rehearse`, criterion/Hot also goes through two untimed
warm-up pairs and 30 untimed sample pairs (15 in each order). The campaign
refuses an incorrect second state even when the first matched.

The default and `--rehearse` paths never clock a start or produce a speed ratio.

**Opt-in timing (idle Windows x64 only).** Under the default machine-wide host
lock, check occupancy without building or loading either emulator:

```text
cargo +stable xtask host-lock -- python -E -s -B remu64/tests/peer_receipt/paired_worker.py --check-host
```

A successful check describes that window only: it does not reserve a future
one. On an idle machine, use a **new, unused** build directory and output
filename for each measurement. Run in the pinned wheel environment:

```text
cargo +stable xtask host-lock -- python -E -s -B remu64/tests/peer_receipt/paired_worker.py --measure-hot --build-dir target/verification/paired-hot-run-01 > paired-hot-run-01.json
python -B remu64/tests/peer_receipt/paired_worker.py --verify-hot paired-hot-run-01.json
```

The clocked mode first refuses competing builders, then builds from a clean
checkout and checks all six shapes with the clock off. After nine consecutive
five-second windows at no more than 2% total busy CPU, it runs **only**
`criterion/Hot` (100,000 guest instructions per start). Two unclocked warmup
pairs precede 30 clocked pairs, half in each execution order. A new context
is created for each pair; *first* and *reused* mean the first and second start
on that context, **not** cold and warm hardware caches. Engine setup, state
snapshots, scheduling and load sampling are outside the clocked calls.

The worker checks for builders at pair boundaries, bounds the gaps between
observations, and checks system busy time minus this process's CPU time over
overlapping windows (at least 250 ms) and over the whole campaign. This is a
sampled load check on a single Windows processor group, not CPU isolation.
Exit 75 means no accepted timing: a busy preflight starts no clocks, and a
mid-run refusal discards all partial intervals. No bypass or retry is implied.

The receipt contains both raw nanosecond intervals for each engine, verification
of the fixed states, observed load, and separate first/reused summaries with
medians by execution order. The ratio is **Unicorn time / Remu64 time** within
each pair. It describes the specified public calls, not process startup, other
workloads, VectRE, or the overall speed of either emulator. Offline replay
checks the observations and recomputes the summaries; it cannot authenticate
who produced a receipt and never runs commands from it.

The Remu64-only benchmark (`cargo xtask bench`) is separate from those paired
measurements. Its Cargo children use the checkout's `target/bench-cache` for
both build and final artifacts, even when Cargo built xtask in a shared cache.
The same cache is reused across runs and included in post-build retention.
This keeps an old worktree's benchmark from supplying a result for this one.

**32-bit BMI correctness (untimed).** On 4,160 fixed register-arithmetic
inputs, Remu64 matched native Win32 arithmetic. The pinned Unicorn 2.1.4
Haswell profile matched 3,777; three specific forms differed. The independent
formula and the guest-visible flags check, exact scope, frozen inputs and
replay commands are in the [BMI32 receipt](evidence/unicorn-2.1.4-win64/mode32-bmi/README.md).
This is not an all-ISA verdict or a strict-gate waiver.

### Unmasked 256-bit move stores across a page boundary

A full-width YMM move store (for example `VMOVDQU [rdi],ymm0`) now reaches
`on_mem_write` **once**, with the start address and all 32 little-endian bytes.
Previously it reported two independent 16-byte attempts; if only the second
faulted, the low half could already be in guest memory. OwnedMemory and
CowMemory now check the whole write before committing either half. The fault
still identifies the first refused byte and the number of bytes outstanding.
A write-hook event records an **attempt**, not a completed write. Clients
that formerly paired two 16-byte events should use the supplied slice length.

This is a fault/repair guarantee for this move path, not a concurrency guarantee
or a change to masked, scattered or repeated stores. Nor does it change the
post-error scalar RIP contract. See the [hardware witness](evidence/ymm-page-store/README.md).

### Reading a full YMM operand after a fault

For an unmasked 32-byte operand handled by the YMM memory helper (for example
`VMOVDQU ymm0,[rdi]` and `VPXOR ymm0,ymm0,[rdi]`), a mapping or protection
hook that returns `Handled` retries the **entire operand** once. Before this
fix, if the low 16 bytes were readable and the high half faulted, changing
the already-readable page in the hook could leave a stale low lane in the
destination register.

A pre-read hook now receives the base and length 32 once, even on a fault.
The fault callback receives the first unreadable address and the remaining
length, not necessarily 32. A successful post-read hook receives the complete
32 bytes; a refused read sends no partial post-read event. Do not pair 16-byte
trace records to reconstruct these reads. This does not change gather, masked
access semantics, the permissions available to the embedder, or the RIP
contract. [Hardware and repair witness](evidence/ymm-page-store/README.md).

### Mode32 segment PUSH client

Run `cargo +stable test --offline --locked --test segment_push` from the
unpacked kit's host directory. The test checks CS, SS, DS, ES, FS and GS at
word and dword operand sizes through the public register/memory API, including
an unaligned push across adjacent mapped pages. It checks final ESP, flags,
instruction completion and both pages. No hypervisor is needed by the client.

The checked-in Win32 capture reports register name, operand bytes, selector read
before PUSH, selector actually pushed, stack delta, and changed flags. Rebuild
`remu64/tests/fixtures/segment32/segment32.c` with the x86 MSVC compiler
(`cl /nologo /O2 /W4 /WX segment32.c`); selector values may vary with the host.
The separate fixed hardware differential uses distinct selectors so a mistaken
register cannot hide behind equal Windows segment values. The strict differential starts the upper half of the dword slot at zero so both permitted results agree. The cross-page client also starts it at a nonzero pattern and accepts only full preservation or full zero extension.

### Mode32 AVX register file

Run `cargo +stable test --offline --locked --test vex_upper` in the unpacked
kit's host directory. The client sets and reads both halves of all eight
architectural YMM registers with distinct nonzero values before NOP,
VZEROUPPER and VZEROALL. The expected halves are a hardware capture, not
another call to the emulator. No WHP or guest vector support is needed on
the consuming machine. The development differential separately reproduces
the capture against a fresh protected-mode hardware partition.

### Mode32 string data faults with a 16-bit address

Run `cargo +stable test --offline --locked --test addr16_strings` from the
unpacked host. The 72 Win32 observations use 18 fixed instructions, distinct
source/destination offsets in both orders, and CX zero or one with nonzero
upper ECX. The client checks access kind, exact byte, operand width, four
registers and the full backing page. A completed zero-count REP must advance
the instruction pointer without touching the page. A fault address is the
data byte, not the instruction pointer. Rebuild the native capture with x86
MSVC from `remu64/tests/fixtures/addr16_strings/string32.c`.

### Mode32 effective-address data faults

Run `cargo +stable test --offline --locked --test addr16_memory` from the
unpacked host. The five fixed cases cover XLAT (including a 16-bit wrap),
loads, stores, a failed PUSH and a masked byte write. They compare the native
fault's data address and read/write kind against the public error, preserve
the stack pointer on the failed push, and distinguish a preceding completed
PCMPEQB from the faulting MASKMOVDQU. The Win32 capture includes all 256 AL
values for three base offsets; columns are case index, offset, AL, access
kind (0 read/1 write) and fault byte. Its sources live together in
`remu64/tests/fixtures/addr16_memory`; assemble `memory32.asm` with x86
`ml /c /coff`, and compile/link `memory32.c` with that object using x86 MSVC.
No host exception handler or native fixture compiler is needed by SDK clients.

### Mode32 branches: a committed instruction followed by a fetch fault

From the unpacked SDK host run `cargo +stable test --offline --locked --test branch16_fetch`.
It replays 141 ordinary Win32 observations at their original code addresses:
all 47 operand-size-overridden near-branch forms, three pinned inputs each.
The public error must be an unmapped **fetch** at the CPU's actual address,
not a data fault at the branch. CALL/RET must already have changed ESP, a CALL
must have written the native two-byte return address, and LOOP must already
have updated its count. No native compiler or hypervisor is needed for replay.

To refresh the rows from an x86 MSVC developer shell, build the fixed fixture in
`remu64/tests/fixtures/branch16` using `ml /c /coff /Fofixed.obj fixed.asm`,
then `cl /O2 /W4 /WX worker.c fixed.obj /Febranch32.exe`. Run
`python capture.py .\branch32.exe` and capture stdout (ASCII). Rows contain
form, variant, encoding, native origin, input AX/CX/EFLAGS (full dwords),
access kind, fault byte, fault EIP, output EAX/ECX/EFLAGS, signed ESP change
and the post-instruction word at entry ESP minus two.

### Mode32 overflow continuation and FS:LEA

From the unpacked SDK host run `cargo +stable test --offline --locked --test scalar32`.
With OF clear, INTO falls through; with OF set, the API reports
`FaultsInUserMode` with RIP **after** the INTO byte. This matches the x86
Windows trap context, not the exception record's address (the opcode).
The two FS-prefixed LEA forms produce an offset, without reading FS memory.
Their addresses wrap at 16 or 32 bits according to the address-size prefix.

The replay uses 120 Win32 observations and needs no host exception handler.
To regenerate them in an x86 MSVC developer shell, in
`remu64/tests/fixtures/scalar32` assemble `ml /c /coff /Fofixed.obj fixed.asm`,
link `cl /O2 /W4 /WX worker.c fixed.obj /Fescalar32.exe`, then capture
ASCII stdout from `python capture.py .\scalar32.exe`. The row contains the
operation ID and encoding; input EAX, ECX, ESI, EDI, EFLAGS; instruction
address, exception address (zero on completion), continuation EIP, exception
code; then the four observed registers and flags.

### Restart after UD2 and refused IRET

**Direct Engine behavior change:** on an unhandled UD2 the saved PC now
names the UD2 itself instead of the next instruction. An invalid-instruction
hook still enters with PC advanced. Handled keeps the continuation or the
hook's redirect; Declined and Stop restore the address of the faulting UD2.
Other execute-time invalid-instruction paths keep their prior policy.

When this engine refuses IRET before reading or applying the interrupt frame,
PC now names the IRET and the stack is untouched. This does not implement a
general interrupt return. It is intentionally different from the OF-set
INTO trap above. Execute `cargo +stable test --offline --locked --test
fault32_pc` from the external host to exercise repair/retry and hook outcomes.

### Partial Windows service installation

Check the result of install_windows_environment. A typed budget refusal from
setup still identifies the failing resource. Raising that limit permits a
retry; it does not finish setup. On an otherwise valid call, FunctionExecutor
returns IncompleteEnvironmentInstall before constructing a frame, using the
heap, or updating either import table. Earlier argument, parsing and ABI/width
errors retain their precedence. The installed-state accessor does not publish
the unfinished layer; the raw environment field can retain it for retry.
This rule does not turn off bare arithmetic calls on an ordinary executor
that never requested Windows services. It is not a guard on direct raw-engine
or WindowsEnvironment operations.

The heap and trampoline builders configure resources; they do not migrate live
guest memory. Reapplying the same effective, installed band retains heap blocks
and registered service addresses. A different band returns `InvalidArgument`.
These builders consume the environment, including on error: do not take a live
environment out of an executor to ask whether a new configuration would fit.
Configure a fresh environment and engine for a different live layout. After a
partial install, an as-yet-unmapped component can still be configured for retry
on the same engine. If a collision moved an installed component, let `install`
check and adopt that placement before reapplying its band.

### Masked stores across a page boundary

`VMASKMOVPS/PD`, `VPMASKMOVD/Q` and `[V]MASKMOVDQU` stores are now one store
each. If any byte the store needs is refused, **none** of the selected elements
is written. Previously each element was written in turn, so a fault on element
k left elements 0..k-1 in guest memory. The fault names the first refused byte
and a size reaching the end of the last selected element. A `Handled` repair
gets one retry for the whole instruction.

Which bytes may fault was measured on the reference host (oracle row set
`masked_stores_at_a_guard_page`, 240 rows):

- `VMASKMOV`/`VPMASKMOV`: an element whose mask bit is clear is never checked
  and never faults.
- `[V]MASKMOVDQU`: all sixteen bytes are checked whatever the mask says, an
  empty mask included. The SDM calls this implementation specific; remu64
  follows this host.

`on_mem_write` still fires once per selected element (once per selected byte
for `MASKMOVDQU`), before the check, so it records attempts. In `Mode32` and
under a `67` prefix, each element's offset now wraps at the address size before
the segment base is added. The `VMASKMOV` loads use the same rule.

### Typed completion from the controller and for Win64 return values

`ExecutionController::execute_guest` and `ExecutionController::execute_with_hooks`
are deprecated, because both return `Ok(())` for a clean stop as well as for
reaching the end address. Their replacements are `execute_guest_with_outcome`
and `execute_with_hooks_outcome`. Each returns `FunctionCallOutcome<()>`:
`StoppedEarly { rip }` for a hook stop such as the zero-page filler's, and
`ReachedReturnAddress(())` only at the end address. The deprecated functions
keep their behaviour.

`FunctionExecutor::execute_win64_function_with_registers` and
`execute_win64_variadic_function_with_registers` return
`FunctionCallOutcome<Win64ScalarRegisters>`. RAX and XMM0 are captured when the
callee reaches its return address and are available only in that variant, as
`Win32CallOutcome` is for the 32-bit frame. `get_return_value` and
`win64_scalar_registers` are unchanged and still read the registers as they
are now. `FunctionCallOutcome` and `FunctionStoppedEarly` are now defined in
`execution_controller` and re-exported from `executor` and the crate root, so
every existing path still names them.

### x87 helpers of the C runtime (FACTS 31)

`CrtHelpers::x87` lists the x86 functions that take their operands in x87
registers: the conversions behind `(int)x` (`_ftol`, `_ftol2`, `_ftol2_sse`,
`_ftoul2`, ...) and the maths functions (`_CIpow`, `_CIsin`, ...).

- `X87Role` gives the result's width and sign or the C function. `pops()` and
  `pushes()` give the stack effect. A function of two arguments has the first
  one in `ST1`.
- Conversions truncate whatever the rounding mode. Every helper leaves the
  control word as it was.
- `X87Effect::Observed`: the body was run and did what the role says. It has the
  registers changed, and the integer a NaN or `1e30` gives. That integer is
  `None` when it depends on the processor the C runtime finds.
- `X87Effect::ByName`: only the name is known, as for an import. The role's own
  facts may be used, nothing more.
- `X87Effect::Refuted`: the name lied. Do not use the role.
- A static function without a name is found by running it (tier `Inferred`).

### x86 exception frames (FACTS 38)

`CrtHelpers::frames` lists the functions that set up or take down their caller's
exception frame: `__SEH_prolog4`, `__EH_prolog3`, `__EH_prolog`, their variants
and epilogues. Each was run; no name is used. Missing: the `_align` variants.

`S` is `ESP` just before the `call` instruction.

- `FrameEffect::Enter`: afterwards `EBP` is `S + ebp`, and `ESP` is `S + esp`
  less the locals, whose size is the stack argument `locals` (0 is at `[S]`). The
  old `EBP` is at `[EBP]`. `saved` gives the registers saved, above the new `ESP`.
- `FrameEffect::Leave`: `ESP` becomes the old `EBP + 4`, `EBP` becomes `[EBP]`, and
  `restored` gives the registers read back, above `S`.
- `handler` and `scope_table` say where the exception handler and the scope table
  come from.

`x86_cxx_frame(&image, function_rva)` gives a function's C++ exception data: what
unwinding each state runs, the `try` blocks, and each `catch` with its type
descriptor, code and the addresses it goes on at. Those addresses are read from
the code of the clause: an empty list means that it always throws, or computes
the address. `None` means that the function's start names no such handler.

## Release window 1, 2026-12-09: the emulate step (V.2, C5, B1) and run diagnostics

The first window under the release-window protocol agreed on 2026-12-09:
remu64 writes this entry, says "WINDOW OPEN at <sha>", and pushes nothing to
main until VectRE says "WINDOW CLOSED". Commits in it: 306ce7a5 and 7320bc75
(V.2), 2c6255a1 (C5), ed23452d (B1), and the run diagnostics (FACTS 53).

**What it buys.** `rdex::emulate` with four budgets on a `PeProcess`
(`rdex/benches/emulate_step.recorded`, pinned, same host): a `jmp $` step
269 -> 133 ns (-51%), a memory loop 311 -> 169 ns (-46%). The plain engine's
figures in `remu64/benches/perf.recorded` are unchanged within their bands.

**API.** Additions only, nothing removed or changed (FACTS 53, additive):
- `Emulated.stats: RunStats`, equal for two equal runs, on every `Ok`:
  `Used { used, limit }` for steps, accesses, bytes written, commit (the most
  `VirtualAlloc` held at once), returned bytes and calls listed;
  `guest_steps + api_steps == steps`; `imports: Vec<ImportCalls>` with exact
  counts by `CallsByModel` whatever `max_calls` cut (their sum is the calls
  listed plus `truncated.calls`); `registers: EndRegisters { gpr, rip, rflags }`
  where the run stopped (`rip` the instruction that would run next);
  `handler_calls`, the first `handlers` and `handlers_cut`. An exception no
  handler took ends the run and is in `ending`. Each handler run names `code`,
  `fault`, `handler`, and `ended() -> HandlerEnd`: its return read by its
  role (continue execution, continue search, execute handler, unwound at,
  nested, collided, returned, unknown value, failed, unfinished), because 0
  means "continue execution" to an x86 or table handler and "continue search"
  to a vectored handler or a filter.
- `ProbeReport.imports` and `ProbeReport.api_steps`, the same counts for a probe.
- `EmulationEnvironment::last_measured() -> Option<Measured>`: `setup` and
  `run` wall times, the run's own `EngineStats`, and the environment's
  cumulative `BudgetSpent` (`None` if the memory cannot measure host bytes).
  `Some` after any run including a cancel; `None` before the first run and
  after a refusal before the guest started.
- `remu64::EngineStats { decodes, slow_fetches }`, `Engine::stats()`
  (cumulative, a clone starts at zero) and `EngineStats::since`.
- `Emulated::executed` is documented as every distinct address once with its
  count, with no cap of its own. An import by ordinal whose name rdex does not
  know is named `<library as in the file>#<ordinal in decimal>`.
- `Engine::instruction_bytes(address) -> Option<&[u8]>`: the bytes of the
  instruction being dispatched, as the engine fetched them. `Some` from just
  before `on_code` for that address until the next step begins; `None` at
  other times, after a nested run, and in a clone. They are the bytes that
  ran: an `on_fetch`-supplied fetch or a 16/32-bit IP wrap is answered as
  executed, where a read of memory would differ. A hook that re-read the
  instruction from memory can use this instead.

**What can be observed differently.**
- A wall-time deadline is read once per step, before dispatch, and once when
  an outermost run starts. An allowance already spent still refuses before any
  hook. A deadline that passes inside a step lets that step's fetch and its
  `on_pre_code`/`on_fetch`/`on_code` hooks run; the instruction does not.
- At a `WallTime` ending of `rdex::emulate`/`function_probe`, the instruction
  at `at` is counted in `steps` and did not run (documented on
  `ProbeEnding::BudgetExhausted`).
- A fetch fault in a step whose deadline has already passed is reported as the
  fault, not as `WallTime`: a guest error is not hidden by a deadline.
- rdex decodes the fetched bytes: an x86 instruction whose IP wraps at
  `0xFFFF_FFFF` is now decoded from the bytes that ran (before, from the bytes
  after it in the 64-bit address space).
- B1 is internal: a fetch on copy-on-write memory proves its window in one
  lookup where `read` would have agreed, and declines (falling back to the
  ordinary fetch, with its faults and hooks) everywhere else.
