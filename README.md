<div align="center">

# remu64

**A pure-Rust x86-64 CPU emulator with a Unicorn-Engine-like API.**

[![MSRV](https://img.shields.io/badge/MSRV-1.100-orange.svg)](https://www.rust-lang.org)
[![Edition](https://img.shields.io/badge/edition-2024-blue.svg)](https://doc.rust-lang.org/edition-guide/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](#license)
[![Arch](https://img.shields.io/badge/target-x86--64-lightgrey.svg)](#)

**English** · [Русский](README.ru.md)

</div>

remu64 decodes and executes x86-64 and 32-bit x86 machine code in Rust, including
**AVX / AVX2**, behind a trait-based API. The core library uses `iced-x86` for decoding
and needs no QEMU or native emulator library.

The workspace also holds **`rdex`**, a Windows machine layer on top of the engine: it reads
minidumps and PE images, recovers functions and types without a PDB, and calls functions
inside a loaded process over an emulated Windows API.

> **Origin.** remu64 was originally hacked together over a weekend by
> [@trumank](https://github.com/trumank). This is a continued fork: the upstream project
> went quiet, so work here is focused on **correctness**, using a differential oracle
> against real silicon and an explicit inventory of coverage and exemptions (see below).

## Highlights

- **Pure-Rust core.** Decoding via [`iced-x86`](https://crates.io/crates/iced-x86); no native
  emulator dependency.
- **Modern ISA, and the list is generated rather than written.** A family is *claimed* when
  remu64's own CPUID — executed in the engine, not read off a table — advertises it: SSE, SSE2,
  SSE3, SSSE3, SSE4.1, SSE4.2, AVX, AVX2, F16C, FMA, BMI1, BMI2, ADX, AES-NI, VAES, SHA-NI,
  PCLMULQDQ, VPCLMULQDQ, POPCNT, LZCNT, MOVBE, CMOV, CMPXCHG16B, FXSR, XSAVE/XSAVEC, MMX and the
  full x87, plus base features such as CX8, TSC, RDTSCP, SYSCALL, CLFSH, CLFLUSHOPT and PREFETCHW.
  RDRAND, RDSEED, SEP and every AVX-512 bit are deliberately clear. The current answer is
  `grep '^FEATURE .* claimed' remu64/tests/isa_surface.expected`.
- **AVX-512 is refused, on purpose, and that is the feature.** An EVEX encoding decodes to the
  same mnemonic as its VEX sibling, so a naive dispatcher runs it on the VEX handler and ignores
  the opmask — a wrong vector, silently. remu64 checks what an encoding *carries* against what
  the handler *models* and refuses the difference by name, rather than guessing.
- **Verified against hardware.** A differential-fuzzing oracle runs the *same* encoded
  instruction on remu64 and on the host CPU and compares registers, flags and memory. In 64-bit
  mode every encoding the engine claims and executes is either oracle-covered or carries a
  written "no case can be written" argument. 32-bit mode is checked the same way, at less depth
  (see [below](#how-the-differential-oracle-works)).
- **Coverage is a checked fact, not a claim.** `remu64/tests/isa_surface.expected` records how the
  engine answers **every** encoding in the claimed instruction set, in both modes; a change to
  what dispatches must change that file in the same commit. A census then asks which of those rows
  an oracle case actually stands behind, and floors every number so it cannot shrink quietly.
- **Pluggable memory.** `Engine` is generic over a `MemoryTrait`, so you can back it with
  fully-owned pages (`OwnedMemory`, Unicorn-style) or a read-only base with a
  copy-on-write overlay (`CowMemory`, used by the minidump loader). Page size is a `const` generic.
- **Ergonomic hooks.** Instrumentation is a Rust trait (`HookManager`), not a C callback.
- **Resource budgets.** `Engine::set_budget` sets ceilings on instruction work, host wall-clock
  time, serviced calls and host memory payload, across resumed and nested runs; a refusal is
  `EmulatorError::BudgetExhausted`. See [`remu64/src/budget.rs`](remu64/src/budget.rs).
- **Batteries included.** `rdex`, the Windows machine layer (below); a trace/inspection **TUI**
  (`remu64-tui`, built on ratatui); a remote-memory protocol (`remu64-protocol`); and a
  real-binary coverage measurer (`remu64-coverage`, driven by `cargo xtask coverage`).

## Crates

The workspace has eight members (`Cargo.toml`); `remu64-coverage` and `xtask` are
`publish = false`.

| Crate | Role |
|-------|------|
| [`remu64`](remu64) | The engine: `Engine` over a `MemoryTrait`, `CpuState`, hooks, the EVEX guard, a per-instruction trace recorder, and instruction semantics split into family modules under `src/engine/instructions/`. |
| [`rdex`](rdex) | The Windows machine layer. See [rdex in brief](#rdex-in-brief). |
| [`remu64-tui`](remu64-tui) | Terminal UI for stepping traces and inspecting CPU/memory at any point in time; serves `remu64-protocol`. |
| [`remu64-protocol`](remu64-protocol) | Small binary protocol for remote memory access: the messages and a `RemoteMemory` client that is itself a `MemoryTrait`. |
| [`remu64-coverage`](remu64-coverage) | Disassembles real shipped binaries and executes every distinct encoding in the engine. Not published; run it through `cargo xtask coverage`. |
| [`xtask`](xtask) | The maintainers' gate runner and off-line tools (`cargo xtask gate`, `coverage`, `bench`, `fuzz`, …). Dependency-free, not published. |
| [`vendor/cpp_demangle`](vendor/cpp_demangle) | `cpp_demangle` 0.6.0 plus a committed `rdex.patch`: bounded parsing and printing for Itanium C++ names. See its [README](vendor/cpp_demangle/README.md). |
| [`vendor/undname`](vendor/undname) | `rdex-undname` 0.1.0, the MSVC demangler behind `rdex::demangle::msvc`: a hard fork of undname 2.1.2 (a port of LLVM's `MicrosoftDemangle`) with every resource of a call bounded and the corrections dbghelp showed. See its [README](vendor/undname/README.md). |

### rdex in brief

- **Readers.** Minidumps (threads, modules, streams, call stacks, hidden modules) and PE images
  at both widths: relocations by the Windows loader's rule, imports and exports with API-set
  resolution, exception and unwind data, debug, load config, resources, certificates, Rich header,
  import hash and Authenticode digest, mitigations, anomalies, the .NET CLR header and metadata
  tables.
- **Functions and types without a PDB.** `function_map`, RTTI for MSVC, Itanium and Rust,
  pointer and jump tables. Addresses are symbolized from a PDB when the `pdb-symbols` feature is
  on, and from the image's own tables otherwise.
- **Calling a function.** Inside a minidump or a PE image, at either width, under the Win64 ABI
  or one of four 32-bit conventions, on a stack placed clear of the process's own memory, over a
  synthetic TEB/PEB and an emulated Windows API with an x64 and an x86 exception dispatcher.
- **`rdex::emulate`** (feature `emulate`, off by default) runs a function, or a whole program
  from its entry point, in a simulated Windows world: files, registry, processes and threads,
  network and web requests, services, windows and messages, keyboard, clipboard and input hooks.
  Libraries the caller gives run their own code, `DllMain` included. A run can be traced, saved
  and resumed, stopped at code it wrote (the unpacked program, which can be saved as a PE file),
  and held to budgets and cancellation. The guest reaches no file, registry key, network address
  or process of the host. **It has not yet been tried on real third-party programs.**
- **`rdex::facts`** is the versioned facade for analysis consumers; its exports and
  `FACTS_VERSION` are recorded in [`rdex/facts.recorded`](rdex/facts.recorded).
- **Features.** Default: `pdb-symbols`, `parallel` (rayon) and `cli` (the `rdex` command-line
  binary, the only user of `clap`). A library consumer can set `default-features = false`; the
  `serde` feature adds `Serialize`/`Deserialize` on result types.
- `MinidumpLoader::load` refuses the native 64-bit view of a WoW64 process, which does not supply
  the 32-bit register state; `load_native_view_of_wow64` opens it explicitly for analysis.

## Quick start

Add the core crate to your `Cargo.toml` (path/git dependency for now):

```toml
[dependencies]
remu64 = { git = "https://github.com/Platon7788/rs-emu" }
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

**You will not get that output from a fresh clone.** The example needs
`StringEncryptionFun_x64.dmp`, a third-party sample this repository may not redistribute. Without
it the run exits 1 after printing where it looked and how to point it at your own dump. The tests
in `rdex/tests/` call functions out of synthetic dumps built by
`rdex/tests/minidump_context_test.rs`'s builder, which is the supported path to a runnable fixture.

See more in [`remu64/examples`](remu64/examples) and [`rdex/examples`](rdex/examples).

## Build & test

```bash
cargo build --workspace
cargo test  --workspace          # unit + integration + the differential oracle
cargo clippy --workspace --all-targets
```

- **Toolchain.** `stable` (`rust-toolchain.toml`); the workspace MSRV is `rust-version = "1.100"`.
- **Host.** Tests must run on an **x86-64 host with AVX**: the differential oracle runs each
  instruction on the host CPU as the reference. Individual tests can skip host-dependent cases on a
  host without the needed CPU features or operating system.
- **Host oracles.** Several `rdex` oracles compare against a real Windows load, a real 32-bit
  process, the MSVC/Windows SDK, clang fixtures, Microsoft's public PDBs or Windows metadata.
  They need that software and reference data, and skip without it unless their strict variable
  is set. A strict variable (the `REMU64_REQUIRE_*` and `RDEX_REQUIRE_*` families; the list is
  `ORACLE_STRICT_ENV` in [`xtask/src/gate/strict_env.rs`](xtask/src/gate/strict_env.rs)) turns
  such a skip into a named failure.
- **A green `cargo test` on an incapable host is not the same result as the maintainer gate.**
  `cargo xtask gate` (fmt, clippy, the suite with every strict variable set, and a semver check)
  needs local corpora and host setup that are not part of this repository.

| Env var | Effect |
|---------|--------|
| `REMU64_DIFF_ITERS`, `REMU64_DIFF_SEED` | Fuzz harder / reproduce a failure (deterministic, seeded SplitMix64). The default is **320** draws per case. |
| `REMU64_REQUIRE_AVX=1` | Turn an AVX host-capability *skip* into a hard failure. |
| `REMU64_REQUIRE_MODE32=1` | Turn the 32-bit oracle's *skip* into a hard failure. |
| `REMU64_ISA_SURFACE_BLESS=1` | Regenerate `remu64/tests/isa_surface.expected` after a deliberate change to what dispatches. |

```bash
# example: hammer the oracle
REMU64_DIFF_ITERS=200000 cargo test -p remu64 --test differential
```

Fuzzing of `rdex`'s hostile-input readers uses the separate `rdex/fuzz` workspace and needs
`cargo-fuzz` and nightly: `cargo xtask fuzz <target> --time <seconds>`. See
[`rdex/fuzz/README.md`](rdex/fuzz/README.md). The normal test suite replays committed findings
and seeds from `rdex/tests/fuzz_regressions/` and `rdex/tests/fuzz_seeds/`.

remu64 builds for generic x86-64 on purpose. A build with `-C target-feature=+avx2,+fma` measured
about 2-3% faster on the interpreter loop (2026-09-13, one host, not re-measured since), but such a
binary dies with `#UD` on a host without AVX2, so it is opt-in only.

### Offline integration kit

From a clean checkout, `python xtask/package_core.py remu64-kit.zip` builds a ZIP with the
packaged core, its locked dependencies and a standalone caller (needs Python 3.11+, Git, stable
Cargo, and a Cargo cache already populated for the locked inputs). From the extracted `host/`
directory:

```text
cargo +stable --config ../engine-kit/.cargo/config.toml run --locked --offline
cargo +stable --config ../engine-kit/.cargo/config.toml test --locked --offline --tests -- --test-threads=1
```

The ZIP identifies its source commit; it is not a signature and not a passed release gate.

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

Coverage spans the 64-bit integer core, shifts and rotates, conditional branches for all 16
condition codes, near control flow, REP string ops, packed-integer SSE2, scalar and packed floating
point, x87, 256-bit AVX, and the crypto and bit-manipulation families the engine advertises. The
authoritative answer to "is *this* encoding covered" is the census, not this sentence; see
[`remu64/tests/differential`](remu64/tests/differential).

**32-bit mode** is checked by the same mechanism: the stub far-jumps into selector `0x23`, the
32-bit user code segment Windows already keeps, runs the instruction there, and returns through a
`retf`. That reaches instructions no 64-bit oracle can express: the BCD adjusts, `INC`/`DEC`
where 64-bit mode reads a REX prefix, `ARPL` where it reads `MOVSXD`, and an absolute `disp32`
where it reads RIP-relative. Only a minority of the suite runs a case in `Mode32` — tests, cases,
and `CODE32` rows with a case of their own: <!-- census:mode32_tests -->65<!-- /census --> / <!-- census:mode32_cases -->692<!-- /census --> / <!-- census:code32_covered -->588<!-- /census --> of <!-- census:code32_total -->2301<!-- /census --> on
<!-- census:differential_census_measured -->2026-12-09<!-- /census -->. The rest is twin-covered: the *same* handler, proven in 64-bit mode and then probed in
both modes from identical state, which is counted and floored apart from coverage.

```bash
cargo test -p remu64 --test differential census -- --nocapture   # what the oracle covers
cargo xtask coverage                                             # what real binaries contain
```

The two answer different questions and have **different denominators**: the census counts
encodings the engine *claims and executes*; `cargo xtask coverage` counts distinct encodings that
appear in real shipped binaries.

## What remu64 does not do

- **AVX-512** is refused per feature, as above.
- The **descriptor queries** (`LAR`/`LSL`/`VERR`/`VERW`/`STR`) and AMD's **3DNow!**/`FEMMS`
  halt the guest with `UnsupportedInstruction`. MMX itself is modelled, on the x87 registers.
- **Extended processor state beyond x87/SSE/AVX** is refused by `XRSTOR` rather than
  half-restored, and `XCR0` is an openly invented constant.
- **`Mode16`** is flat-model only: loading a segment register sets its selector and not its base,
  so `DS:[BX]` resolves to `BX`. It does *not* halt — it returns `Ok(())` and reads the wrong
  address. It has no oracle coverage: the host offers no 16-bit code segment to compare against.
- The crate docs (`remu64/src/lib.rs`, "What this emulator does not model") carry these in full.

For `rdex`:

- **`rdex::emulate` has not yet been tried on real third-party programs.** Its world is simulated,
  and a call to an API rdex does not model ends the run and names the API.
- **32-bit PE page rights are not hardware-checked**: the reference the x64 check uses does not
  exist for a 32-bit image.
- **A `MiniDumpNormal` dump carries no code**, so a call out of one fails at the callee's entry;
  calling functions needs `MiniDumpWithFullMemory`.
- **`Abi::Thiscall32` is measured by hand only**; the other 32-bit conventions are checked against
  the host CPU by an oracle.
- **A PE32 image has no `.pdata`**, so its functions have starts but **no extents**
  (`FunctionMap` reports `None`, never an estimate).
- **Everything is measured against one host.** Every oracle's reference is the maintainer's CPU
  and Windows; "hardware-verified" here means *that* hardware.

## Readiness, measured

Every figure below is printed by a command, named beside it. The census cells are held to
`remu64/tests/census.recorded` by `cargo test -p xtask`; the other rows are dated snapshots. If
this table and the tool disagree, the tool is right.

| What | Measured | Ready | Printed by |
|---|---|---|---|
| **64-bit ISA vs silicon** | <!-- census:code64_covered -->2410<!-- /census --> covered · <!-- census:code64_uncovered -->0<!-- /census --> uncovered · <!-- census:code64_exempt -->44<!-- /census --> argued exemptions of <!-- census:code64_total -->2454<!-- /census --> | `██████████` <!-- census:code64_accounted_pct -->100.0<!-- /census -->% accounted (<!-- census:code64_covered_pct -->98.2<!-- /census -->% covered, <!-- census:code64_exempt_pct -->1.8<!-- /census -->% argued) | `cargo test -p remu64 --test differential census -- --nocapture` |
| **32-bit ISA vs silicon** | <!-- census:code32_covered -->588<!-- /census --> covered · <!-- census:code32_twin_covered -->1667<!-- /census --> twin-covered · <!-- census:code32_exempt -->46<!-- /census --> exempt · **<!-- census:code32_residue -->0<!-- /census --> residue** of <!-- census:code32_total -->2301<!-- /census --> | `██████████` <!-- census:code32_accounted_pct -->100.0<!-- /census -->% accounted (<!-- census:code32_covered_or_twin_pct -->98.0<!-- /census -->% covered-or-twin, <!-- census:code32_exempt_pct -->2.0<!-- /census -->% argued) | same command |
| **Function calls, 2×2** | 4 of 4 cells (minidump or PE, x64 or x86) load *and* run a function | `██████████` 100% of cells | `cargo test --workspace` (the `*_oracle` binaries) |
| **PE and minidump structures** | <!-- census:pe_classified -->12<!-- /census --> of <!-- census:pe_directories -->16<!-- /census --> data directories and <!-- census:stream_classified -->18<!-- /census --> of <!-- census:stream_types -->22<!-- /census --> stream types read, compared or refused by name | `██████████` <!-- census:pe_ignored -->0<!-- /census --> directories and <!-- census:stream_ignored -->0<!-- /census --> streams present in real input and ignored | `RDEX_REQUIRE_STRUCTURE_CENSUS=1 cargo test -p rdex --test structure_census -- --nocapture` |
| **rdex Windows API shims** | <!-- census:api_population -->1276<!-- /census --> registered · <!-- census:api_called_unnamed -->0<!-- /census --> called-only-by-a-binary-that-never-names-them · <!-- census:api_never_called -->18<!-- /census --> called by nothing | `█████████░` <!-- census:api_called_pct -->98.6<!-- /census -->% | `RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex --test api_census` |
| **Real shipped binaries** | 85.8% of distinct x64 encodings execute, 85.5% of x86; 99.84% of all instructions counted (58 x64 and 43 x86 shipped binaries) — taken 2026-09-07, **not re-measured since** | `████████░░` | `cargo xtask coverage` — **a different denominator** |
| **Function starts vs. PDB ground truth** | FuncPEval corpus, 2026-09-23, not re-measured since: x64 precision **0.970**, recall **0.993** · x86 precision 0.942, recall 0.347 as starts; precision and recall are separate numbers, and no comparison with a published F1 is claimed | `█████████░` | `cargo xtask funcpeval --corpus <FuncPEval>` — off-line; figures in `rdex/tests/funcpeval.recorded` |
| **Hostile input, fuzzed** | dated runs per target in `rdex/fuzz/README.md`; "no finding" means only "none in those hours" | `██████░░░░` | `cargo xtask fuzz <target> --time <s>` — off-line; the suite replays `rdex/tests/fuzz_regressions/` |
| **Mutation coverage** | `remu64`: 8 of the engine's 52 files measured · 2615 mutants · 426 survivors, each named and argued | `██░░░░░░░░` 8 of 52 engine files | `cargo xtask mutants --recheck`; `remu64/tests/mutants.recorded` |
| **Hand-written checks** | <!-- census:handwritten_unchecked -->1635<!-- /census --> of <!-- census:handwritten_population -->2203<!-- /census --> oracle-uncovered rows are run by no hand-written test (<!-- census:handwritten_binaries -->181<!-- /census --> binaries, <!-- census:handwritten_encodings -->1762<!-- /census --> encodings) | `██░░░░░░░░` <!-- census:handwritten_checked_pct -->25.8<!-- /census -->% | the census command above |

**Read the last two rows as the honest ones**: the rows above them say what has been proven;
these say what has not been *asked*. "Uncovered" means a case could be written and has not been;
an "exemption" always means *no case can be written, and here is the argument* — never "this is
fine". The shipped-binary row counts encodings that appear in real binaries, not encodings the
engine claims, and is not comparable to the census rows.

## Credits

- Original author: [@trumank](https://github.com/trumank) — [`trumank/remu64`](https://github.com/trumank/remu64).
- This fork is maintained by [@Platon7788](https://github.com/Platon7788), with correctness
  work developed with the help of Claude.

## License

Dual-licensed under either of:

- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)

at your option.
