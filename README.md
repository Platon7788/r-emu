<div align="center">

# remu64

**A pure-Rust x86-64 CPU emulator with a Unicorn-Engine-like API.**

[![MSRV](https://img.shields.io/badge/MSRV-1.100-orange.svg)](https://www.rust-lang.org)
[![Edition](https://img.shields.io/badge/edition-2024-blue.svg)](https://doc.rust-lang.org/edition-guide/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](#license)
[![Arch](https://img.shields.io/badge/target-x86--64-lightgrey.svg)](#)

**English** · [Русский](README.ru.md)

</div>

## Offline integration kit

From a clean engine checkout, run:

```text
python xtask/package_core.py remu64-kit.zip
```

Requires Python 3.11+, Git, stable Cargo, and a Cargo cache already populated for
the locked inputs. The builder stays offline and refuses to overwrite an existing
ZIP. Commit changes to the engine, client and packaging script first: the script
that runs must match the builder at the revision named in the ZIP. This checks
local build provenance; it is not a signature. Extract the whole archive and,
**from its `host/` directory**, run:

```text
cargo +stable --config ../engine-kit/.cargo/config.toml run --locked --offline
```

This external client reports completion (`eax=42`), a refused SIMD control, and
an unmapped fetch separately. Use `engine-kit/remu64` as the path dependency for
your own client; see the archive README for Cargo source configuration. The ZIP
identifies the source commit, not a passed release gate. From the extracted
`host/` directory you can run the same public API contracts without the
repository, a registry download or changes to the manifest:

```text
cargo +stable --config ../engine-kit/.cargo/config.toml test --locked --offline --tests -- --test-threads=1
```

The included suite covers both memory backings, budget and resume behavior,
typed refusals and numerical state. Its named targets are listed in
`STATUS.json`; it is not the engine's full maintainer or performance gate.
Maintainers can test
the build and relocation with `python xtask/test_package_core.py`.

---

[Embedding guide: supported modes, Cargo features, ABI examples and acceptance](docs/EMBEDDING.md).

<!-- claims-pointer -->
**Claims vocabulary.** What a green command proves is spelled out in
[`docs/CLAIMS.md`](docs/CLAIMS.md). Project status was reviewed against `main` on
**2026-10-07**: H10's heap and trampoline placement is complete; H5's TUI work remains
open. The development plans of that review cover [C++ class recovery](docs/superpowers/plans/2026-09-29-class-recovery.md)
and the [program-model kit](docs/superpowers/plans/2026-10-01-program-model-kit.md).
Since then (checked against `main` on **2026-12-07**): `rdex::emulate` runs a function or a
whole program in a simulated Windows world, and unpacking by emulation is in `main`.
Planned work and changes in unmerged worktrees are not delivered capabilities;
[`docs/VECTRE-HANDOFF.md`](docs/VECTRE-HANDOFF.md) records the implemented consumer API, and
[`docs/VECTRE-REQUESTS-STATUS.md`](docs/VECTRE-REQUESTS-STATUS.md) is the request ledger as it stood on 2026-11-16.

remu64 decodes and executes x86-64 and 32-bit x86 machine code in Rust, including
**AVX / AVX2**, behind a trait-based API. The core library uses `iced-x86` for decoding
and needs no QEMU or native emulator library. The workspace's Windows host oracles
have additional compiler, SDK and reference-data requirements (see [Build & test](#build--test)).

> **Origin.** remu64 was originally hacked together over a weekend by
> [@trumank](https://github.com/trumank). This is a continued fork: the upstream project
> went quiet, so work here is focused on **correctness**, using a differential oracle
> against real silicon and an explicit inventory of coverage and exemptions (see below).

## Highlights

- **Pure-Rust core.** Decoding via [`iced-x86`](https://crates.io/crates/iced-x86); no native emulator dependency.
- **Modern ISA, and the list is generated rather than written.** A family is *claimed* when
  remu64's own CPUID — executed in the engine, not read off a table — advertises it: SSE, SSE2,
  SSE3, SSSE3, SSE4.1, SSE4.2, AVX, AVX2, F16C, FMA, BMI1, BMI2, ADX, AES-NI, VAES, SHA-NI,
  PCLMULQDQ, VPCLMULQDQ, POPCNT, LZCNT, MOVBE, CMOV, CMPXCHG16B, FXSR and the full x87, plus
  base features such as CX8, TSC, RDTSCP, SYSCALL, CLFSH, CLFLUSHOPT and PREFETCHW. This list is
  a summary; `grep '^FEATURE .* claimed' remu64/tests/isa_surface.expected` is the current answer;
  MMX, RDRAND, RDSEED, SEP and every AVX-512 bit are deliberately clear (XSAVE/XSAVEC
  are claimed since P1.14 and oracle-covered by `differential/xsave.rs`).
- **Measured against real shipped code, not against an argument about compilers.**
  The recorded `cargo xtask coverage` sweep disassembled 58 x64 binaries (System32 and, where the listed toolchain
  is installed, the Rust toolchain; the list header says 59 with 6 optional) and 43
  32-bit `SysWOW64` binaries and *executed* every distinct encoding in the engine:

  | | x64 | x86 |
  | --- | --- | --- |
  | instructions counted | 66,400,365 | 32,278,742 |
  | reach a dispatch arm | **99.9855%** | **99.8546%** |
  | execute without halting | **99.8415%** | **99.8338%** |
  | distinct encodings executing | **85.7625%** (1271/1482) | **85.5308%** (999/1168) |
  | functions containing a halt | 292 / 826,553 (0.0353%) | n/a (no `.pdata`) |
  | binaries with no such function | **24 of 58** | n/a |

  The x64 sample is swept function-scoped through `.pdata`; the x86 one linearly, and the tool
  prints the discount that costs (most of the 32-bit tail is switch-table data read as code —
  see [X3](docs/plans/production.md)).

  **Re-taken 2026-09-07, after the alignment `#GP` landed**, because that change could have moved
  it the wrong way: 219 encodings now *refuse* a misaligned operand where they used to answer, and
  any the sweep fed an unaligned address would have counted as a halt. Measured, it did not —
  distinct encodings executing went **up**, 1269→1271 at x64 and 996→999 at x86, and the halting
  percentages did not move. The command remains the authority; this table is a dated snapshot.
  **Not re-measured since 2026-09-07**, and the engine has changed since — among other things a
  far transfer that would change the code width is now refused by name (2026-09-22) and a fault
  inside a `REP` leaves the hardware's state (2026-09-23) — so read the table as that day's answer.
- **AVX-512 is refused, on purpose, and that is the feature.** An EVEX encoding decodes to the
  same mnemonic as its VEX sibling, so a naive dispatcher runs it on the VEX handler and ignores
  the opmask — a wrong vector, silently. remu64 checks what an encoding *carries* against what
  the handler *models* and refuses the difference by name. `VPXORQ` is the only handler that
  models an opmask; `VPCMPEQB` models a mask-register *operand* and still refuses a write-mask
  on it. Everything else halts rather than guessing.
- **Pluggable memory.** `Engine` is generic over a `MemoryTrait`, so you can back it with
  fully-owned pages (`OwnedMemory`, Unicorn-style) or a read-only base with a
  copy-on-write overlay (`CowMemory`, used by the minidump loader). Page size is a `const` generic.
- **Ergonomic hooks.** Instrumentation is a Rust trait (`HookManager`), not a C callback.
- **Verified against hardware.** A differential-fuzzing oracle runs the *same* encoded
  instruction on remu64 and on the host CPU and compares registers, flags and memory. For
  64-bit mode this is closed: **every encoding the engine claims and executes is either
  oracle-covered or carries a written "no case can be written" argument — the gap list is empty.**
  32-bit mode is checked the same way — by far-jumping the host into a compatibility-mode code
  segment — but only a minority of its encodings have a case so far, concentrated where the modes
  genuinely differ.

  **The counts are deliberately not written here.** They move with every wave, and a number copied
  into a document is the thing this project has been bitten by; take them from the tool:

  ```bash
  cargo test -p remu64 --test differential census -- --nocapture
  ```

  which prints both modes with a floor under every figure. See
  [Coverage, in the engine's own words](#coverage-in-the-engines-own-words).
- **Coverage is a checked fact, not a claim.** `remu64/tests/isa_surface.expected` records how the
  engine answers **every** encoding in the claimed instruction set, in both modes.
  Implement something and the file must change in the same commit; regress and it fails the same
  way. A second test, the census, then asks which of those rows an oracle case actually stands
  behind, and floors every number so it cannot shrink quietly.
- **Batteries included.** `rdex`, the Windows machine layer: minidump and PE readers at both
  widths, function and type recovery without a PDB, a symbolizer, and a function caller over a
  synthetic TEB/PEB and an emulated Windows API. Behind the `emulate` feature, `rdex::emulate`
  runs a function, or a whole program from its entry point, in a simulated Windows world, and can
  stop at code the program wrote and save the unpacked program as a PE file. Also a trace/inspection **TUI** (`remu64-tui`,
  built on ratatui), a remote-memory protocol (`remu64-protocol`), and a real-binary coverage
  measurer (`remu64-coverage`, driven by `cargo xtask coverage`).

## Architecture

Every box below is a real crate or a real group of modules, and every arrow is a real
dependency (dotted: `cargo` invocations), pointing from the user to what it uses: a
`[dependencies]` line between workspace crates, or a `use crate::…` from a module in one group to a
module in the other. Inside `rdex` the arrows are the principal ones — the module
graph has cycles (`function_map` uses `rtti`, which uses `pe_symbolizer`, which uses
`function_map`), and drawing every edge would hide the shape. Re-derive it with
`grep -oE 'crate::[a-z_0-9]+' rdex/src/<module>.rs`. Each box names its main modules, not all of
them; `rdex/src/lib.rs` is the full list. Reviewed against `main` on 2026-10-07; re-checked on
2026-12-07 for the rdex module lists, the `emulate` box and its arrows, the two file counts and
the `xtask` commands.

```mermaid
flowchart TB
    subgraph REMU["remu64 · the engine"]
        direction TB
        DEC["iced-x86 decoder<br/>+ engine/decode_cache.rs"]
        ENG["engine.rs · Engine&lt;M, const PS&gt;<br/>EngineMode: Mode64 · Mode32 · Mode16"]
        EVEX["engine/evex.rs<br/>EVEX guard: AVX-512 refused by feature"]
        INSTR["engine/instructions/<br/>28 family modules"]
        CPU["cpu.rs · CpuState<br/>GPR · XMM/YMM · k0-k7 · RFLAGS · MXCSR · x87"]
        F80["f80.rs · soft 80-bit float"]
        MEM["memory.rs · MemoryTrait<br/>OwnedMemory · CowMemory"]
        HOOK["hooks.rs · HookManager"]
        TRACE["trace.rs · DeltaRecorder<br/>per-instruction state delta"]
        ERR["error.rs · EmulatorError<br/>budget.rs · Budget and resource accounting"]
    end

    subgraph RDEX["rdex · the Windows machine layer + the rdex CLI"]
        direction TB
        EMU["running untrusted code<br/>emulate (feature emulate) · function_probe · sandbox<br/>winapi/world: the simulated Windows world"]
        RUN["running code<br/>vm_context · executor · execution_controller<br/>fastcall · win32_call · tracer"]
        WIN["emulated Windows<br/>winapi/ (111 files: shims, exception dispatch,<br/>heap, TLS, sync, loader, the world …) · syscall"]
        PROC["process model<br/>process_trait (VmMemory) · pe_process<br/>address_space · peb · teb_worlds · unwind"]
        MD["minidumps, dumper folders and captured heaps<br/>minidump_loader · minidump_memory · minidump_streams<br/>minidump_modules · thread_context · wow64_context · call_stack<br/>dump_heap · process_snapshot · dump_folder · piece_memory"]
        PEF["PE readers<br/>pe_file · pe_inspect · pe_image · sparse_image · pe_relocations<br/>pe_imports · pe_exports · pe_exception · pe_debug<br/>pe_load_config · pe_resources · pe_certificates · pe_load_note"]
        PROV["provenance, identity, .NET<br/>pe_provenance · pe_identity · pe_rich · pe_security<br/>pe_dvrt · pe_anomalies · pe_clr · clr_metadata"]
        FUNC["functions, types and data without a PDB<br/>function_map · pe_seeds · pe_seh · pe_cxx_eh · frame_facts<br/>rtti · pointer_tables · evidence · virtual_calls<br/>crt_helpers · objects · data_map"]
        SYM["names<br/>pe_symbolizer · symbolizer · demangle<br/>apiset · pe_imports_rebuild"]
        XC["shared analysis inputs and contracts<br/>parsed_image · cancel · diagnostics · limits · api_census"]
        FAC["facts<br/>versioned consumer facade"]
    end

    VEND["vendored demanglers<br/>rdex-undname · cpp_demangle"]
    TUI["remu64-tui<br/>ratatui trace debugger + protocol server"]
    PROTO["remu64-protocol<br/>wire format + RemoteMemory client"]
    COV["remu64-coverage<br/>real-binary sweep"]
    XT["xtask<br/>gate · gate-host · coverage · funcpeval · probe-reach · mutants · bench<br/>fuzz · demangle-eval · demangle-witness · class-witness · class-eval<br/>dump-corpus · corpus-check · host-lock · worktrees"]

    ENG --> DEC
    ENG --> EVEX
    ENG --> INSTR
    ENG --> ERR
    INSTR --> CPU
    CPU --> F80
    ENG --> MEM
    ENG --> HOOK
    TRACE -->|"implements"| HOOK

    EMU --> RUN
    EMU --> WIN
    EMU --> PROC
    EMU --> FUNC
    RUN -->|"drives"| ENG
    RUN --> WIN
    RUN --> PROC
    RUN --> SYM
    WIN --> PROC
    WIN --> PEF
    PROC --> PEF
    PROC --> MD
    PROC -->|"VmMemory is an Arc of dyn MemoryTrait"| MEM
    MD --> PEF
    MD --> PROC
    MD -->|"MinidumpMemory implements"| MEM
    SYM --> FUNC
    SYM --> PEF
    SYM --> VEND
    FUNC --> PEF
    FUNC --> PROV
    PEF --> PROV
    FAC --> FUNC
    FAC --> MD
    FAC --> PEF
    FAC --> XC

    TUI --> ENG
    TUI --> RUN
    TUI -->|"places the stack"| PROC
    TUI --> MD
    TUI --> SYM
    TUI --> PROTO
    PROTO -->|"RemoteMemory implements"| MEM
    COV --> ENG
    XT -.->|"cargo run -p remu64-coverage"| COV
    XT -.->|"cargo run --example funcpeval"| FUNC
```

*The two census recorders (`remu64/src/insn_census.rs`, `rdex/src/api_census.rs`) are off unless
their environment variable is set and exist to answer "what does nothing check?"; `xtask` has no
dependencies and reaches the other crates only by running `cargo`.*

### Crates

The workspace has eight members (`Cargo.toml`); `remu64-coverage` and `xtask` are
`publish = false`.

| Crate | Role |
|-------|------|
| [`remu64`](remu64) | The engine: `Engine` over a `MemoryTrait`, `CpuState`, hooks, the EVEX guard, a per-instruction trace recorder, and instruction semantics split into 28 family modules under `src/engine/instructions/`. |
| [`rdex`](rdex) | The Windows machine layer. Reads minidumps (threads, modules, streams, call stacks, hidden modules) and PE images at both widths (relocations by the Windows loader's rule, imports and exports with API-set resolution, exception and unwind data, debug, load config, resources, certificates, Rich header, import hash and Authenticode digest, mitigations, anomalies, the .NET CLR header and metadata tables). Recovers functions and types without a PDB (`function_map`, RTTI for MSVC, Itanium and Rust, pointer and jump tables). Symbolizes addresses, from a PDB when the `pdb-symbols` feature is on and from the image's own tables otherwise. The `rdex` command-line binary is behind the `cli` feature (on by default, the only user of `clap`), so a library consumer that sets `default-features = false` compiles no clap. An x64 function whose `.pdata` begin sits in `int3` alignment filler starts at its first instruction, and the filler resolves as `<function>$filler_<VA>` (`PE0116`). Calls a function inside either kind of process under the Win64 ABI or one of four 32-bit conventions, on a stack placed clear of the process's own memory (preferred top `0x7000_0000_0000` at 64 bits), over a synthetic TEB/PEB and an emulated Windows API with an x64 and an x86 exception dispatcher. Behind the `emulate` feature, `rdex::emulate` runs a function, or a whole program from its entry point, in a simulated Windows world: files, registry, processes and threads, network and web requests, services, windows and messages, keyboard, clipboard and input hooks, with the libraries the caller gives running their own code, `DllMain` included. A run can be traced, saved and resumed, stopped at code it wrote (the unpacked program, which can be saved as a PE file), and held to budgets and cancellation. The default loader refuses the **native 64-bit view of a WoW64 process**; an explicit analysis API opens that view without inventing 32-bit registers (see below). |
| [`remu64-tui`](remu64-tui) | Terminal UI for stepping traces and inspecting CPU/memory at any point in time; serves `remu64-protocol`. |
| [`remu64-protocol`](remu64-protocol) | Small binary protocol for remote memory access: the messages and a `RemoteMemory` client that is itself a `MemoryTrait`. |
| [`remu64-coverage`](remu64-coverage) | Disassembles real shipped binaries and executes every distinct encoding in the engine. Not published; run it through `cargo xtask coverage`. |
| [`xtask`](xtask) | The gate runner and the project's off-line tools: `cargo xtask gate`, `gate-host` (host prerequisites only), `coverage`, `funcpeval`, `probe-reach`, `mutants`, `bench`, `fuzz`, `demangle-eval`, `demangle-witness`, `class-witness`, `class-eval`, `dump-corpus`, `corpus-check`, `host-lock` (run a command under the host lock) and `worktrees`. Dependency-free, not published. |
| [`vendor/cpp_demangle`](vendor/cpp_demangle) | `cpp_demangle` 0.6.0 plus the committed `rdex.patch`: bounded parsing and printing for Itanium C++ names. The gate checks the fork against the upstream release and its patch; standing equivalence tests check its output. |
| [`vendor/undname`](vendor/undname) | `rdex-undname` 0.1.0, the MSVC demangler behind `rdex::demangle::msvc`: a hard fork of undname 2.1.2 (a port of LLVM's `MicrosoftDemangle`), synced to LLVM `llvmorg-23.1.2`, with every resource of a call bounded (depth, stack, output, arena, work, nodes) and the corrections dbghelp showed. Held to `UnDecorateSymbolName` by a 50k-name gate sample and to the pristine release by a standing equivalence test; its README says what changed and how to sync LLVM. Replaced the vendored `msvc-demangler` 0.11.0 in wave 6 task DEMANGLE-UNDNAME. |

For analysis consumers, `rdex::facts` is the versioned facade: its exports and
`FACTS_VERSION` are recorded in `rdex/facts.recorded`. It includes parsed-image
readers, cancellation options, function and type evidence, virtual-call queries,
captured-heap analysis and TEB/PEB views with their evidence and diagnostics, the object
census, the data map, process snapshots and dumper folders, CRT helpers and x86 exception
frames, and under the `emulate` feature everything in `rdex::emulate`. At FACTS version 42
the facade holds 684 items; `rdex/facts.recorded` is the authority for both numbers. See
[`docs/VECTRE-HANDOFF.md`](docs/VECTRE-HANDOFF.md) for the API contract and declared changes.

`MinidumpLoader::load` refuses the native 64-bit view of a WoW64 process, which
does not supply the 32-bit register state. `load_native_view_of_wow64` explicitly opens it for analysis;
its captured registers are the native 64-bit state, not the 32-bit program's state.

## Quick start

Add the core crate to your `Cargo.toml` (path/git dependency for now):

```toml
[dependencies]
remu64 = { git = "https://github.com/Platon7788/r-emu" }
```

### Execute some code

```rust
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, Permission, Register};

let mut engine = Engine::new(EngineMode::Mode64);
engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

// mov rax, 0x1337; mov rbx, 0x42; add rax, rbx
let code = [0x48, 0xC7, 0xC0, 0x37, 0x13, 0x00, 0x00,
            0x48, 0xC7, 0xC3, 0x42, 0x00, 0x00, 0x00,
            0x48, 0x01, 0xD8];

engine.memory.write(0x1000, &code).unwrap();
engine.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0).unwrap();

assert_eq!(engine.reg_read(Register::RAX), 0x1337 + 0x42);
```

### Hook every instruction

Every hook returns a decision, not `()` — `HookAction::{Continue, Skip, Stop}` — so any hook can
steer or halt the run:

```rust
use remu64::hooks::{HookAction, HookManager};
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, Permission, Register};

struct MyHooks;

impl<M: MemoryTrait> HookManager<M> for MyHooks {
    fn on_code(
        &mut self,
        engine: &mut Engine<M>,
        address: u64,
        _size: usize,
    ) -> remu64::Result<HookAction> {
        println!("exec @ {:#x}, RAX = {:#x}", address, engine.reg_read(Register::RAX));
        Ok(HookAction::Continue)
    }
}

let mut engine = Engine::new(EngineMode::Mode64);
let mut hooks = MyHooks;
let code = [0x48, 0xC7, 0xC0, 0x37, 0x13, 0x00, 0x00,
            0x48, 0xC7, 0xC3, 0x42, 0x00, 0x00, 0x00,
            0x48, 0x01, 0xD8];
engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
engine.memory.write(0x1000, &code).unwrap();
engine.emu_start_with_hooks(0x1000, 0x1000 + code.len() as u64, 0, 0, &mut hooks).unwrap();
```

### Call a function inside a minidump

`rdex` can load a Windows minidump and call a function inside it — e.g. the
[Dumpulator](https://github.com/mrexodia/dumpulator#calling-a-function) sample that decrypts a string:

```console
$ cargo run --release --example string_encryption_fun
Using TEB address 0x24e000 from thread 2476
decrypted: 'this is an encrypted string'
```

**You will not get that output from a fresh clone**, and the example says so rather than
pretending: it needs `StringEncryptionFun_x64.dmp`, a third-party sample this repository may not
redistribute and cannot synthesize. Without it the run exits 1 after printing where it looked,
what the file is and how to point it at your own dump. The *capability* is not what is missing —
`rdex/tests/` calls functions out of synthetic dumps built by
`rdex/tests/minidump_context_test.rs`'s builder, which is the supported path to a runnable
fixture.

See more in [`remu64/examples`](remu64/examples) and [`rdex/examples`](rdex/examples).

## Build & test

The checkout has a **75 GB soft target budget**. Maintenance runs after builds, never as a size-based build veto. See [cache retention and Windows setup](docs/TARGET-BUDGET.md).

```bash
cargo build --workspace
cargo test  --workspace          # unit + integration + the differential oracle
cargo clippy --workspace --all-targets
cargo xtask gate-host            # host prerequisites only; no tests, timing or release marker
cargo xtask gate                 # preflight, fmt --check, clippy -D warnings, clippy-no-pdb, the suite, api
```

A checkout with more than one private dump-record set can pin the qualified
set for both `gate-host` and the normal pre-push gate. Put its **independently
verified** 64-digit SHA-256 in `local-records/gate-records.sha256` (untracked).
Hash the concatenated UTF-8 rows `relative/path<TAB>lowercase-file-sha256<LF>`,
sorted by relative path with slash separators; the 16-digit display digest is
not a pin. Set `RDEX_DUMP_FOLDER_RECORDS` and the matching `RDEX_SYMBOL_STORE`
in the shell that will run Git. A mismatch fails before the gate steps; do
not update the pin just to silence a refusal. The pin verifies records, not
the symbol store or test results. Without a pin, the normal corpus checks and
the end-of-run check for changed records still apply.

If that corpus also needs a particular CRT image in the symbol store, put one
UTF-8 tab-separated row in `local-records/gate-store-witness.tsv`:
`DLL-basename<TAB>PE-store-key<TAB>full-SHA-256`. Take the key and hash from
the independently qualified image, not from the candidate being checked. The
key is the eight hex timestamp digits plus the unpadded nonzero hex image
size. Use a simple DLL stem (ASCII letters/digits, hyphens, underscores).
Both gate commands check the first occupied exact key in the consumer's store
order. A missing, unreadable or different image fails before the build steps.
This optional check reads at most 64 MiB of image data plus a one-byte size
probe. It neither downloads nor loads the DLL and does not replace the corpus
tests' PE identity, signature or restoration checks.


**Enable the pre-push hook once per clone:**

```bash
git config core.hooksPath .githooks
```

The hook runs `cargo xtask gate` — `preflight`, then `fmt --check`, then `clippy -D warnings`,
then `clippy-no-pdb`, then the suite with
**every** strict-mode variable set (`REMU64_REQUIRE_*` for host capabilities and
`RDEX_REQUIRE_*` for the `rdex` oracles and censuses; the list is `ORACLE_STRICT_ENV` in
`xtask/src/gate/strict_env.rs`, a test derives it from the sources rather than from this sentence, and it is
the authority — do not hand-count it here, which this sentence itself used to do: it used to
print a total and a split here, and both were a wave out of date), then `api` —
`cargo semver-checks check-release` on `rdex` and `remu64` against the commit in
`rdex/semver-baseline.rev`, red on a breaking change unless the baseline moved with a declared
`breaking:` line — stopping at the first failure and naming it; six steps. Every oracle gets a strict-mode variable and a `preflight` term, so a
green run cannot mean a skipped oracle; the gate refuses to start on a host that cannot execute
the differential oracle at all — or that lacks a tool a step needs: `cargo-semver-checks` for the
api step, and Python with `pefile` (`pip install pefile==2024.8.26`) for the imphash and Rich-header
legs of `rdex/tests/pe_provenance_host_oracle.rs`, both named by `preflight` with their install line.
It also needs a **local symbol store** holding the Microsoft public PDBs the PDB legs of three
`rdex` oracles compare against (`function_map_host_oracle.rs`, `pe_seh_host_oracle.rs`,
`pointer_tables_host_oracle.rs`): set `RDEX_SYMBOL_STORE` to `;`-separated roots in `symstore`
layout. If unset, the gate uses the default roots in `rdex/tests/symbol_store/mod.rs`.
The list is `GATE_IMAGES` in
`rdex/tests/symbol_store/mod.rs` — the images, not the PDB names, because `System32` and `SysWOW64`
`combase.dll` both name `combase.pdb` with different keys — and that file gives the `symchk` loop
that rebuilds the store from the Microsoft public symbol server (about 260 MB for this host's
builds; again after every Windows update, which changes every key). `preflight` reads each image's
`RSDS` record and names every image whose exact PDB key no root holds, with the command that
fetches it; its pass line names the roots it verified. A leg that still compares fewer modules than
its floor fails by name under its `RDEX_REQUIRE_*` variable rather than reading zero. `git push --no-verify` bypasses it on purpose; skipping it *by
accident* is what it exists to prevent.

- **Toolchain is `stable`** (`rust-toolchain.toml`, which records why the exact pin was
  abandoned and what `stable` moving costs); the workspace MSRV is a separate number,
  `rust-version = "1.100"`, the minimum supported compiler. The 2026-11-16 dependency
  refresh was built clippy-clean with Rust 1.100.0 stable.
- **The full gate requires Windows x86-64** with the CPU features and compatibility-mode
  support checked by `preflight`; individual tests can skip host-dependent cases elsewhere.
  The host oracles also use the MSVC/Windows SDK and clang fixtures. An ordinary
  `cargo test` pass on an incapable host is not the same result as a green gate.

Additional preflight requirements:

- Set `RDEX_WIN32_METADATA` to your pinned Windows metadata store. The default root,
  required packages, licence terms, hashes and rebuild
  instructions are in [`rdex/tests/win32_metadata/mod.rs`](rdex/tests/win32_metadata/mod.rs).
- Disk space (decimal GB): the build drive needs 37 GB minus the build directory's existing
  size, with an 11 GB minimum; the temporary drive needs another 3 GB. When both
  use one drive, the requirements are added. `TMP`/`TEMP` must resolve to a path
  no longer than 40 characters. These measured limits are in
  [`xtask/src/gate/room.rs`](xtask/src/gate/room.rs).

`cargo xtask worktrees` lists worktree HEADs, merge status and build-directory sizes.
Its `--clean --merged` option removes build artifacts from unlocked, merged worktrees,
refusing directories with a held build lock.

Fuzzing uses the separate `rdex/fuzz` workspace and requires `cargo-fuzz` and nightly.
`cargo xtask fuzz <target> --time <seconds>` runs one target. The targets are the
`[[bin]]` entries of `rdex/fuzz/Cargo.toml`: `clr_metadata`, `pointer_tables`,
`pe_relocations`, `minidump_streams`, `demangle`, `pe_image`, `data_map`,
`dump_folder_manifest`, `pe_resources`, `frame_facts`, `mapped_sections`,
`crt_helpers` and `x86_discovery`.
Fuzzing is off-line; the stable gate replays committed findings and seeds from
`rdex/tests/fuzz_regressions/` and `rdex/tests/fuzz_seeds/`.

| Env var | Effect |
|---------|--------|
| `REMU64_DIFF_ITERS`, `REMU64_DIFF_SEED` | Fuzz harder / reproduce a failure (deterministic, seeded SplitMix64). The default is **320**, and it is a measurement rather than a round number: `alu_forms` first reaches every flag rule it compares between 97 and 104 draws, `cases::` at exactly 196, and two of the seeds tried leave `sbb al,imm8` without a set `OF` at 256. What pins the *depth* is not this number but the reach tallies on `Harness`, which assert what the draws reached rather than how many there were. |
| `REMU64_REQUIRE_AVX=1` | Turn an AVX host-capability *skip* into a hard failure (use in CI on capable hardware). |
| `REMU64_REQUIRE_AVX512F=1` | Same, for the AVX-512F comparisons. |
| `REMU64_REQUIRE_MODE32=1` | Turn the 32-bit oracle's *skip* into a hard failure. It skips only where the host offers no 32-bit user code segment. |
| `RDEX_REQUIRE_*=1` | Strict conditions for the `rdex` host oracles and censuses. The current names are the `RDEX_REQUIRE_*` entries in [`ORACLE_STRICT_ENV`](xtask/src/gate/strict_env.rs), including the metadata and heap oracles. Each missing requirement becomes a named failure. `cargo xtask gate` sets every entry. |
| Additional `REMU64_REQUIRE_*=1` entries | Strict conditions for CPU features and censuses, including the sibling binaries the hand-written census re-runs. [`ORACLE_STRICT_ENV`](xtask/src/gate/strict_env.rs) is the complete list; `cargo xtask gate` sets all entries. |
| `REMU64_ISA_SURFACE_BLESS=1` | Regenerate `remu64/tests/isa_surface.expected` after a deliberate change to what dispatches. |

```bash
# example: hammer the oracle
REMU64_DIFF_ITERS=200000 cargo test -p remu64 --test differential
```

### Building for the host CPU: an opt-in, dated measurement

remu64 builds for generic x86-64 and **that is the default on purpose**. A binary built with
`+avx2` does not run on a host without AVX2: it dies with `#UD` at whatever point LLVM happened to
put the first wide instruction, not at load, which is the same hazard as advertising an
instruction family through CPUID before it is implemented. Nothing here is in `.cargo/config.toml`,
so nobody gets it by accident.

Task 109 measured about **2-3% on the interpreter loop** on its reference host on
**2026-09-13**, using this opt-in:

```bash
RUSTFLAGS="-C target-feature=+avx2,+fma" cargo build --release -p remu64
```

Measured on an i7-11700 by task 109 — three arms alternated at the invocation level over 33
rounds, minimum pass per run, compared **within** each round because the host drifts 8% between
them. Median over the 18 rounds where both arms were believed, and the sign test beside it,
because the per-round spread (±10%) is larger than the effect:

| workload | `+avx2,+fma` vs generic | rounds the flag won |
|---|---|---|
| `hot_loop` | **0.976** (2.4% faster) | 16/18 |
| `straight_line` | **0.972** (2.8% faster) | 15/18 |
| `decode` | **0.983** (1.7% faster) | 15/18 |
| `cold_line`, `fetch`, `inst_bytes_buf`, `exec_check` | 0.996-1.001 | 8-11/18, i.e. a coin |

**In that comparison, `-C target-cpu=native` did not improve the interpreter loop.** On the same
host, over 20 paired rounds, it bought nothing on `hot_loop` (0.999, 12/20) and was ~2% *slower*
on `straight_line` (1.020, winning 4/20). On this part it turns on AVX-512 — which remu64 refuses
to *emulate* by feature — and pays for it in frequency rather than in throughput.

The gain is **not** the packed handlers being autovectorised: `hot_loop` is `inc rax; inc rbx;
jmp -8`, with no lane, no memory operand and no float in it, and it is the workload that moved
most. What changes is global codegen — three-operand VEX encodings for scalar work, and wider
inlined `memcpy`.

**That historical run found no changed answers.** `cargo xtask gate` passed under both
flag sets, with the same tree digest and the same 2594 passing tests as the generic build,
`isa_surface.expected` byte-identical;
and the differential oracle was additionally run at `REMU64_DIFF_ITERS=20000` (62x the gate's
default) under each, 516 cases, zero failures. That check is the point of the exercise rather than
a formality: this engine's floating-point handlers are compared against silicon bit for bit, and a
single contracted multiply-add would be a defect wearing a speedup's clothes.

These are the results of the 2026-09-13 comparison, including its test and case counts.
The flag comparison has not been re-run since, and the toolchain has moved to Rust 1.100
(`4657ff17`); re-measure with an idle host before applying its percentages to a current build.

## How the differential oracle works

Hand-written tests written by the same person who wrote the implementation share blind
spots (an ADC carry-out bug once survived a full green suite). The oracle removes that
class of bug structurally by using the **host CPU as the source of truth**:

```mermaid
flowchart LR
    SEED["seeded SplitMix64<br/>REMU64_DIFF_SEED · 320 draws per case by default"] --> ST["machine state<br/>+ encoded instruction"]
    ST --> REMU["remu64 executes<br/>Mode64 or Mode32"]
    ST --> HOST["host CPU executes<br/>JIT stub, 64-bit"]
    ST --> HOST32["host CPU executes in compatibility mode<br/>far jump to selector 0x23, retf back"]
    REMU --> CMP{compare<br/>regs · flags · mem}
    HOST --> CMP
    HOST32 --> CMP
    CMP -->|match| OK["pass"]
    CMP -->|diverge| FAIL["fail + exact repro seed"]
```

Coverage spans the 64-bit integer core, the full shift/rotate family, conditional branches for
all 16 condition codes, near control flow (CALL/RET/indirect), REP string ops, packed-integer
SSE2, scalar/packed floating point, x87, 256-bit AVX, and the crypto and bit-manipulation
families the engine advertises — FMA, AES-NI/VAES, SHA-NI, PCLMULQDQ/VPCLMULQDQ, BMI1/BMI2 and
ADX. The authoritative answer to "is *this* encoding covered" is the census, not this sentence;
see [`remu64/tests/differential`](remu64/tests/differential).

**32-bit mode is checked by the same mechanism, and is not yet at the same depth.** The obvious
reading is that it cannot be checked at all — the
oracle runs inside a 64-bit process, so the same bytes do not mean the same instruction. The way
through is a **compatibility-mode excursion**: the stub far-jumps into selector `0x23`, the
32-bit user code segment Windows already keeps, runs the instruction there, and returns through a
`retf`. It was measured before anything was built on it — 200,000 round trips at 53 ns each,
executing `DAA`, an opcode that *cannot* execute in 64-bit mode at all, which is what proves the
processor really changed mode.

That reaches instructions no 64-bit oracle can express, rather than merely ones it was missing:
the BCD adjusts, `INC`/`DEC` where 64-bit mode reads a REX prefix, `ARPL` where it reads
`MOVSXD`, and an absolute `disp32` where it reads RIP-relative. Three bugs found this way were
caught by nothing else in the suite, because the instructions carrying them cannot run in 64-bit
mode.

Only a minority of the suite runs a case in `Mode32` — the census prints how many tests, how
many cases, and how many `CODE32` rows have a case of their own (<!-- census:mode32_tests -->65<!-- /census --> / <!-- census:mode32_cases -->692<!-- /census --> / <!-- census:code32_covered -->588<!-- /census --> of <!-- census:code32_total -->2289<!-- /census --> on
<!-- census:differential_census_measured -->2026-12-04<!-- /census -->); the rest is twin-covered, which the census defines and floors separately. Everything
twin-covered is the *same* handler, proven in 64-bit mode and then probed in both modes from
identical state — real evidence for the arithmetic, and evidence for what the modes do
differently only where the probe can reach it. That was closed on 2026-09-17
([X9](docs/plans/production.md)): every uncovered `CODE32` row is twin-covered or names its
exemption; the residue is **0**. The twin rule is blind to what the SDM defines differently
"in 64-bit mode", so H7 in [docs/plans/hardening.md](docs/plans/hardening.md) ran those families in
the mode one by one and was closed on 2026-09-18; the blindness is a property of the rule, which is
why twin coverage is counted and floored apart from coverage.

`EngineMode::Mode16` is **not** covered and cannot be by this route — an exhaustive scan of every
user-reachable descriptor on this host found no 16-bit code segment. That is why it is documented
rather than built out: `Mode16` decodes 16-bit code with a 2-byte stack slot and 16-bit addresses
**on a flat address space, with no real-mode segmentation**. Loading a segment register sets its
selector and not its base, so `DS:[BX]` resolves to `BX`. See the `EngineMode` docs, and the crate
docs' "What this emulator does not model", which also covers MMX and the descriptor queries
(`LAR`/`LSL`/`VERR`/`VERW`/`STR`).

## Coverage, in the engine's own words

Do not take a coverage number from this file. Take it from the suite, which prints it on every
run and floors it so it cannot shrink quietly:

```bash
cargo test -p remu64 --test differential census -- --nocapture   # what the oracle covers
cargo xtask coverage                                             # what real binaries contain
```

The two answer different questions and have **different denominators**, which is worth saying
because conflating them has caused a wrong claim here before:

| | denominator | what it means |
| --- | --- | --- |
| the census | every encoding `isa_surface.expected` says the engine *claims and executes* | is there an oracle case behind this encoding? |
| `cargo xtask coverage` | every distinct encoding that actually appears in 101 shipped binaries (the 58 x64 + 43 x86 of the recorded sweep) | does the engine run the code people ship? |

On **<!-- census:differential_census_measured -->2026-12-04<!-- /census -->** the census answered **CODE64: <!-- census:code64_covered -->2307<!-- /census --> covered / <!-- census:code64_uncovered -->0<!-- /census --> uncovered / <!-- census:code64_exempt -->135<!-- /census --> named exemptions
of <!-- census:code64_total -->2442<!-- /census -->**, and **CODE32: <!-- census:code32_covered -->588<!-- /census --> covered / <!-- census:code32_twin_covered -->1569<!-- /census --> twin-covered / <!-- census:code32_exempt -->132<!-- /census --> exempt / <!-- census:code32_residue -->0<!-- /census --> residue of <!-- census:code32_total -->2289<!-- /census -->**. That snapshot is carried here to say
what shape the answer has; it moves with every wave, the command above is the authority, and the
numbers in this paragraph and in the table below are held to `remu64/tests/census.recorded` — the
censuses write it, and `cargo test -p xtask` fails when a README cell and the record disagree.

An "exemption" always means *no case can be written and here is the argument* — MMX operands the
engine has no register file for, `XGETBV` reading an `XCR0` that is a different constant on each
side, host state remu64 deliberately does not model — never "this is fine". "Uncovered" means the
opposite: a case that could be written and has not been. **At `CODE64` there are none**; the seven
that were the XSAVE family were closed, and the 32-bit column is where the remaining work is.

## What remu64 does not do

Written here rather than only in a plan, because a limitation recorded where nobody meets it is
one nobody finds. The engine's own crate docs (`remu64/src/lib.rs`, "What this emulator does not
model") carry the four absences that are decisions rather than gaps: **MMX** and the
**descriptor queries** halt the guest with `UnsupportedInstruction`; **extended processor state
beyond x87/SSE/AVX** is refused by `XRSTOR` rather than half-restored, and `XCR0` is an openly
invented constant; and **`Mode16`** is flat-model-only and does *not* halt — it returns `Ok(())`
and reads the wrong address, which is why it carries the loudest warning of the four. AVX-512 is
refused per feature, as above.

**Resource budgets apply across runs on the same engine**, including resumed
and nested runs. `Engine::set_budget` sets ceilings on instruction work, host
wall-clock time, serviced calls and host memory payload without resetting usage.
`budget_spent` reports usage when the memory backing can report its payload.
These ceilings are separate from `emu_start`'s per-call instruction count and
timeout. Wall-time checks are cooperative, and calls count only where the
embedder uses `charge_call`, as `rdex` does for emulated Windows services.
The host-memory ceiling requires a supporting backing and limits tracked
payload, not total process memory or guest address space. Budget refusals use
`EmulatorError::BudgetExhausted`. See [`remu64/src/budget.rs`](remu64/src/budget.rs).

Beyond the engine, the deliverable is a 2×2 — run a function out of a minidump *or* a PE file,
at *either* width. **All four cells now load, and all four run**, at the oracle strength each has
earned — which is not the same strength, and the table says which is which rather than rounding
up:

| | minidumps | PE images |
| --- | --- | --- |
| **x64** | **works.** `MinidumpLoader` + `CowMemory` over a read-only dump; the Win64 ABI is hardware-verified by its own oracle | **works.** `PeProcess` maps sections, applies relocations and binds imports, and `pe_process_host_oracle.rs` requires **every mapped byte and every page right** to match a real Windows load |
| **x86** | **loads, and runs.** Architecture is an honest read (`INTEL`/`IA32_ON_WIN64`), contexts are read at 32-bit widths, and `wow64_host_oracle.rs` checks the 32-bit TEB against a real 32-bit process. `win32_join_oracle.rs` then **runs three functions out of a full-memory dump of a live WoW64 process and requires the answers that process itself produced** — including one that walks the dump's captured TEB and PEB through `FS`. **A `MiniDumpNormal` dump will not do**: it carries no code | **loads, and runs.** 60,829,696 bytes of 41 SysWOW64 images, all relocated (1,084,349 `HIGHLOW` sites), matched against `LOAD_LIBRARY_AS_IMAGE_RESOURCE`; and `win32_join_oracle.rs` calls four functions out of a PE through `PeProcess` — across its synthetic TEB and PEB, its import trampolines, and a deliberately relocated base — against a real 32-bit thread's own answers. **Page rights are still not hardware-checked** — `DONT_RESOLVE_DLL_REFERENCES` refuses a 32-bit image, so the reference the x64 cell uses does not exist here |

What a user should know before reaching for `rdex`:

- **The 32-bit ABI is hardware-verified**, like the Win64 one: Stage 6.7's oracle
  (`rdex/tests/win32_abi_oracle.rs`) cross-compiles an `i686-pc-windows-msvc` fixture, runs its
  compiler-emitted callees under `remu64` in `Mode32` and again on this CPU through a
  compatibility-mode excursion, and requires the two to agree — and it checks every emulated
  import's `__stdcall` argument count against the `_Name@N` decoration in the Windows SDK's own
  x86 import libraries. **One convention is not covered**: `Abi::Thiscall32` is implemented and
  its rules were measured by hand against `cl.exe`; `extern "thiscall"` compiles on the stable
  toolchain for `i686-pc-windows-msvc`, so the fixture can grow a `__thiscall` callee — until it
  does, the convention is measured by hand only.
- **`pe_symbolizer` reads both widths now, and is still separate from the loader**: it reads
  symbols out of memory something else already mapped. The `"Not PE_64BIT"` refusal went with wave
  6 task 11 (`ec5f198`, 2026-09-22), which put the PDB-free `function_map` behind it. A PE32 image
  has no `.pdata`, so its functions have starts (Guard CF table, SafeSEH table, exports, RTTI
  vtables, entry point, TLS callbacks) and **no extents** (`FunctionMap` reports `None`, never an
  estimate). `function_map_host_oracle.rs` holds the map to the PDBs on six `SysWOW64` modules as
  well as on x64 ones, where the symbol store has the PDB.
- **The end-to-end 32-bit run is now measured, not inferred.** `rdex/tests/win32_join_oracle.rs`
  cross-compiles a 32-bit fixture, runs it as a **real WoW64 process** so its answers come from
  this CPU, and then runs the *same* functions two more ways: out of the **PE file** through
  `PeProcess`, and out of a **full-memory minidump of that very process** through
  `MinidumpLoader`. Seven comparisons, all agreeing, and each one names the seam it crosses —
  the base `PeProcess` chose (checked with the image deliberately relocated, so
  `PEB.ImageBaseAddress` and the preferred base are different numbers), the synthetic TEB and PEB
  it builds and points `FS` at, the import trampolines `bind_pe_imports` writes into the image's
  own IAT, and on the dump side the captured TEB and PEB and the dump's own bound imports. A row
  that could not run at all is capped at zero, so a harness that skipped everything cannot be
  green.
- **What that run does *not* cover.** The join fixture is one program with three callees, so it
  exercises `Abi::Stdcall32` with four integer arguments and nothing else — the argument-shape
  matrix (`double`, `float`, by-value aggregates, `__int64` and struct returns, `__cdecl` and
  `__fastcall`) is `win32_abi_oracle.rs`'s, and that oracle still bypasses `PeProcess`. The dump
  cell needs `MiniDumpWithFullMemory`: a `MiniDumpNormal` dump carries no code, and every call
  out of one fails at the callee's entry.

All of these are planned in full, in the order the measurements suggest: see
[docs/plans/production.md](docs/plans/production.md)'s queue.

## Readiness, measured

**Every figure below is printed by a command, and the command is named beside it.** They were
taken on different days, and each row says which; the census cells are held to
`remu64/tests/census.recorded` by `cargo test -p xtask`, the rest are dated snapshots. If this table
and the tool disagree, the tool is right. That rule is not decoration — a stale number copied into
a document is the specific defect this project has been bitten by more than once.

The phases come from `docs/plans/production.md`; wave 6 is the subsequent `rdex` work for
VectRE. Development status below was reviewed against `main` on **2026-10-07**, and the
wave 6 and program-model boxes again on 2026-12-07; each measurement in the table retains its
own date. The test count here is that of the Rust 1.99 dependency refresh (`4f710dff`,
2026-10-07): all six gate steps passed, 4812 tests passed, 0 failed and 41 ignored, and the six
fuzz targets of that day built as instrumented release binaries on nightly. It is not a count
of the current tree; the Rust 1.100 refresh (`4657ff17`) records none.

```mermaid
flowchart LR
    P1["Phase 1 · 64-bit ISA<br/>done 2026-09-06"]
    P2["Phase 2 · PE images<br/>done"]
    P3["Phase 3 · 32-bit process layer<br/>done"]
    P4["Phase 4 · performance<br/>P4.0-P4.3 done, and H9<br/>open: basic-block translation, long-term"]
    P5["Phase 5 · product<br/>P5.2, P5.5, P5.6 done · P5.1, P5.3 decided against<br/>open: P5.4, TUI breakpoints and state editing"]
    W6["Wave 6 · rdex for VectRE<br/>H10 placement, sparse images, reader hardening, facts facade, resource budgets,<br/>emulation of functions and whole programs, unpacking by emulation delivered<br/>open: remaining audits"]
    CL["Class recovery<br/>evidence tiers and virtual-call queries delivered<br/>remaining work: see the class-recovery plan"]
    KIT["Program-model kit<br/>captured-heap walker, object census and data map delivered<br/>further work: see the plans"]
    P1 --> P2 --> P3 --> P4 --> P5
    P3 -.-> W6
    W6 --> CL --> KIT
```

| What | Measured | Ready | Printed by |
|---|---|---|---|
| **64-bit ISA vs silicon** | <!-- census:code64_covered -->2307<!-- /census --> covered · <!-- census:code64_uncovered -->0<!-- /census --> uncovered · <!-- census:code64_exempt -->135<!-- /census --> argued exemptions of <!-- census:code64_total -->2442<!-- /census --> | `██████████` <!-- census:code64_accounted_pct -->100.0<!-- /census -->% accounted (<!-- census:code64_covered_pct -->94.5<!-- /census -->% covered, <!-- census:code64_exempt_pct -->5.5<!-- /census -->% argued) | `cargo test -p remu64 --test differential census -- --nocapture` |
| **32-bit ISA vs silicon** | <!-- census:code32_covered -->588<!-- /census --> covered · <!-- census:code32_twin_covered -->1569<!-- /census --> twin-covered · <!-- census:code32_exempt -->132<!-- /census --> exempt · **<!-- census:code32_residue -->0<!-- /census --> residue** of <!-- census:code32_total -->2289<!-- /census --> | `██████████` <!-- census:code32_accounted_pct -->100.0<!-- /census -->% accounted (<!-- census:code32_covered_or_twin_pct -->94.2<!-- /census -->% covered-or-twin, <!-- census:code32_exempt_pct -->5.8<!-- /census -->% argued) | same command |
| **The 2×2 deliverable** | 4 of 4 cells load *and* run a function | `██████████` 100% of cells | `cargo test --workspace` (the `*_oracle` binaries) |
| **PE and minidump structures** | <!-- census:pe_classified -->12<!-- /census --> of <!-- census:pe_directories -->16<!-- /census --> data directories and <!-- census:stream_classified -->18<!-- /census --> of <!-- census:stream_types -->22<!-- /census --> stream types read, compared or refused by name | `██████████` <!-- census:pe_ignored -->0<!-- /census --> directories and <!-- census:stream_ignored -->0<!-- /census --> streams present in real input and ignored | `RDEX_REQUIRE_STRUCTURE_CENSUS=1 cargo test -p rdex --test structure_census -- --nocapture` |
| **rdex Windows API shims** | <!-- census:api_population -->1249<!-- /census --> registered · <!-- census:api_called_unnamed -->0<!-- /census --> called-only-by-a-binary-that-never-names-them · <!-- census:api_never_called -->18<!-- /census --> called by nothing | `█████████░` <!-- census:api_called_pct -->98.6<!-- /census -->% | `RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex --test api_census` |
| **Public API documented** | 0 undocumented public items in the 2026-10-07 gate in the project's own four library crates (`remu64`, `rdex`, `remu64-protocol`, `remu64-tui`; plus the vendored `rdex-undname`, which carries `#![warn(missing_docs)]` too), and in `rdex` built in its publishable shape (`--no-default-features --features serde`); held by `#![warn(missing_docs)]` under the gate's `clippy -D warnings` and `clippy-no-pdb` steps | `██████████` 100% | `cargo rustc -p <crate> --lib -- -W missing_docs` |
| **Real shipped binaries** | 85.8% of distinct x64 encodings execute, 85.5% of x86; 99.84% of all instructions counted — taken 2026-09-07, **not re-measured since** | `████████░░` see note | `cargo xtask coverage` — **a different denominator** |
| **Function starts vs. PDB ground truth** | FuncPEval, measured 2026-09-23 **before task PAD's filler rule** and not re-measured since: x64 (543,564 starts) precision **0.970**, recall **0.993** · x86 (549,256): precision 0.942, recall 0.347 as starts, plus a 232,663-offer candidate tier at 0.998 precision | `█████████░` see note | `cargo xtask funcpeval --corpus <FuncPEval>` — dated, off-line, **not a gate step**; figures in `rdex/tests/funcpeval.recorded` |
| **Hostile input, fuzzed** | Snapshot from 2026-09-27: `clr_metadata` ~173 M inputs and 3,301 saved inputs compared with System.Reflection.Metadata, 0 unnamed disagreements; `pointer_tables` ~1.1 M inputs after its generator fixes; `demangle` 6.2 M inputs; `pe_relocations` and `minidump_streams` 30 min each. Ten findings in rdex and its vendored demanglers were fixed with committed regressions. Target resource oracles bound work relative to input; mapped-image readers are bounded relative to the mapped address space, capped at 1 GiB. This dated run is not a measurement of the 13 current targets; runs from 2026-10-19 on are dated in `rdex/fuzz/README.md`. | `██████░░░░` see note | `cargo xtask fuzz <target> --time <s>` — off-line, **not a gate step**; the gate replays `rdex/tests/fuzz_regressions/`; details in [the consumer ledger](docs/VECTRE-REQUESTS-STATUS.md) |
| **Instruments audited** | probed by injection in tasks 64, 86 and 91 (2026-09-06 to 2026-09-11); **not re-counted since**, and every oracle added after that is unprobed unless its own task says otherwise | not re-measured | `docs/plans/production.md`, "The instruments, probed rather than trusted — 2026-09-11" |
| **Mutation coverage** | `remu64`: all 8 files in the sweep's scope measured (2026-09-03 to 2026-09-13) · 2615 mutants · 426 survivors, every one named and argued; the other 44 of the engine's 52 files are outside the scope, each on a `not-measured:` line. `rdex`: 28 files measured by hand outside that sweep, several only on the lines a task changed (2026-09-19 to 2026-10-24) · 5,148 mutants · 921 survivors, each named | `██░░░░░░░░` 8 of 52 engine files | `cargo xtask mutants --recheck` (the 8-file scope, `remu64/tests/mutants.recorded`); `rdex/tests/mutants.recorded` |
| **Hand-written checks** | <!-- census:handwritten_unchecked -->1634<!-- /census --> of <!-- census:handwritten_population -->2279<!-- /census --> oracle-uncovered rows are run by no hand-written test (<!-- census:handwritten_binaries -->179<!-- /census --> binaries, <!-- census:handwritten_encodings -->1740<!-- /census --> encodings) | `██░░░░░░░░` <!-- census:handwritten_checked_pct -->28.3<!-- /census -->% | the census command above |

**Read the last three rows as the honest ones.** The rows above them say what has been proven;
these say what has not been *asked*. Every number in a census row — the ISA rows, the structures row, the
shims row, the hand-written row — is an HTML-comment `census:key` marker over
`remu64/tests/census.recorded`, which the census that prints the number writes under its `BLESS`
variable (`REMU64_CENSUS_BLESS=1`, `RDEX_CENSUS_BLESS=1`) and checks on every other run; `cargo test
-p xtask` holds the markers to the record, so a cell here cannot outlive its measurement. In
particular:

- **"Instruments audited" is about measuring mechanisms that were made to fail on purpose.** Of
  the 55 probed in the first pass (task 64, 2026-09-06), several could pass while measuring nothing
  — including the entire `rdex` oracle surface, which reported `ok` with all strict variables set.
  Tasks 86 and 91 probed more by 2026-09-11. The population has grown with every wave since and
  nobody has re-counted it, so this row carries no number rather than an old one.
- **Mutation coverage is the strongest available test of "can these tests fail at all"**, and every
  file in scope has now been run — `packed_misc.rs` alone took 11 h 11 m for its 587
  mutants. What the row does *not* say is that the scope is the whole engine: it is eight of 52
  files, and `remu64/tests/mutants.recorded` names all 52, the unmeasured ones on `not-measured:`
  lines.
- **The shipped-binary row has a different denominator from every other row** and is not
  comparable to them: it counts encodings that appear in 101 real binaries, not encodings the
  engine claims. Conflating the two has produced a wrong claim here before.
- **The function-start row is the one number here measured against somebody else's corpus.**
  FuncPEval (CODASPY 2025) is Chromium v109 and Conti v3 with ground truth taken from their PDBs
  through Microsoft's DIA API; the whole corpus was measured, nothing sampled. Read *precision* and
  *recall* as the two separate numbers they are — the "per mille" coverage figure `rdex`'s oracles
  print is recall, not precision. `.pdata` alone reaches recall 0.866 on Chromium x64, which is the
  paper's own published ceiling, so the rest of that 0.993 is exactly what the other evidence kinds
  are worth. The paper's padding-randomisation control moves no start on any of the 139 image pairs.
  The metric is function-start-per-address; at least four incompatible metrics circulate in that
  field, so **no comparison with a published F1 is claimed**. The corpus's ground truth is not a
  partition of the code — 16,105 of the 16,546 x64 "false" starts lie in the ~6.9 MB of code it
  claims no function for — so the record also prints precision under a second, stated definition
  (the corpus's starts, plus an address outside every ground-truth function that the image's own
  Guard CF, `.pdata`, thunk or SafeSEH tables make the first byte of a separately entered unit):
  **0.99749** on Chromium x64. On the Conti x64 half, precision is 1.00000.
  `rdex/tests/funcpeval.recorded` carries the date (2026-09-23), the corpus revision, every figure,
  both definitions, and what the numbers do not say. Those figures predate wave 6 task PAD, which
  moves a `.pdata` begin inside `int3` alignment filler to the first instruction; its own triage
  run (`cargo run --release -p rdex --example funcpeval_triage`, 2026-09-23, recorded in
  `docs/VECTRE-REQUESTS-STATUS.md`) took the "int3 padding" false-start class from 658 to 0 on
  Chromium x64, but the precision
  and recall above have **not** been re-taken on the tree that carries it.
- **Everything is measured against one host.** Every oracle's reference is this machine's CPU and
  this machine's Windows, and several argued exemptions rest on that explicitly. "Hardware-verified"
  here means *this* hardware.

## Roadmap

Correctness-first, with a test gate for each completed integration. Read the plans
as dated development records; a proposed task or an unmerged worktree does not
establish a delivered API.

- [docs/VECTRE-HANDOFF.md](docs/VECTRE-HANDOFF.md) — the API contract and declared changes;
  [docs/VECTRE-REQUESTS-STATUS.md](docs/VECTRE-REQUESTS-STATUS.md) — the consumer's requests,
  a ledger frozen on 2026-11-16.
- [C++ class-recovery plan](docs/superpowers/plans/2026-09-29-class-recovery.md) —
  evidence, hierarchy, virtual calls and object-layout recovery.
- [Program-model kit](docs/superpowers/plans/2026-10-01-program-model-kit.md) and
  [K2 object-census method](docs/superpowers/plans/2026-10-02-k2-objects-method.md) —
  captured heaps, objects, stacks, globals and the subsequent model. The captured-heap
  walker, the object census (`rdex::objects`) and the data map (`rdex::data_map`) are in
  `main`; consult the plans for later pieces.
- [Wave-6 plan](docs/superpowers/plans/2026-09-18-vectre-requests-wave-6.md) — reader
  hardening and VectRE integration, including its 2026-09-28 addendum. Its September
  stop point is historical; cumulative resource budgets are implemented, and so is
  unpacking by emulation (`Call::until_written_code` and `ProgramFile` in `rdex::emulate`,
  `fdedc55b` and `620c05e8`).
- [docs/plans/hardening.md](docs/plans/hardening.md) — H1–H4 and H7–H10 are complete;
  H5 (TUI) remains open.
- [docs/plans/production.md](docs/plans/production.md) — completed production phases,
  measurements and the remaining P5.4 TUI work;
  [docs/ROADMAP.md](docs/ROADMAP.md) — ISA and performance detail;
  [docs/plans/dual-architecture.md](docs/plans/dual-architecture.md) — the 32-bit and PE work.
- [Real-binary coverage study](docs/research/2026-09-02-real-binary-coverage.md) — the
  dated 2026-09-02 study and method. Current measurements come from `cargo xtask coverage`.

## Credits

- Original author: [@trumank](https://github.com/trumank) — [`trumank/remu64`](https://github.com/trumank/remu64).
- This fork is maintained by [@Platon7788](https://github.com/Platon7788), with correctness
  work developed with the help of Claude.

## License

Dual-licensed under either of:

- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)

at your option.
