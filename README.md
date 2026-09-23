<div align="center">

# remu64

**A pure-Rust x86-64 CPU emulator with a Unicorn-Engine-like API.**

[![Rust](https://img.shields.io/badge/rust-1.98-orange.svg)](https://www.rust-lang.org)
[![Edition](https://img.shields.io/badge/edition-2024-blue.svg)](https://doc.rust-lang.org/edition-guide/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](#license)
[![Arch](https://img.shields.io/badge/target-x86--64-lightgrey.svg)](#)

**English** · [Русский](README.ru.md)

</div>

---

<!-- claims-pointer -->
**Claims vocabulary.** What a green command actually proves — and what it does not — is spelled in [`docs/CLAIMS.md`](docs/CLAIMS.md). Remaining honesty/docs work is queued in [`docs/plans/hardening.md`](docs/plans/hardening.md).

remu64 decodes and executes 64-bit x86 machine code entirely in Rust — no QEMU, no C
toolchain, no linking headaches. It implements the modern **AVX / AVX2** instructions that
Unicorn's older QEMU core is missing (the ones you hit the moment a real Windows binary
calls `memcpy`), and it does so behind a small, hackable, trait-based API.

> **Origin.** remu64 was originally hacked together over a weekend by
> [@trumank](https://github.com/trumank). This is a continued fork: the upstream project
> went quiet, so work here is focused on **correctness** — every instruction is measured
> against real silicon by a differential oracle (see below).

## Highlights

- **Pure Rust.** Decoding via [`iced-x86`](https://crates.io/crates/iced-x86); zero native dependencies.
- **Modern ISA, and the list is generated rather than written.** A family is *claimed* when
  remu64's own CPUID — executed in the engine, not read off a table — advertises it: SSE, SSE2,
  SSE3, SSSE3, SSE4.1, SSE4.2, AVX, AVX2, FMA, BMI1, BMI2, ADX, AES-NI, VAES, SHA-NI,
  PCLMULQDQ, VPCLMULQDQ, POPCNT, LZCNT, CMOV, CMPXCHG16B, FXSR and the full x87.
  `grep '^FEATURE .* claimed' remu64/tests/isa_surface.expected` is the current answer;
  MMX, F16C, MOVBE, RDRAND, RDSEED, SEP and every AVX-512 bit are deliberately clear (XSAVE/XSAVEC
  are claimed since P1.14 and oracle-covered by `differential/xsave.rs`).
- **Measured against real shipped code, not against an argument about compilers.**
  `cargo xtask coverage` disassembles 58 x64 binaries (System32 and, where the listed toolchain
  is installed, the Rust toolchain; the list header says 59 with 6 optional) and 43
  32-bit `SysWOW64` binaries and *executes* every distinct encoding in the engine:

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
  engine answers **every** encoding in the claimed instruction set, in both modes — 7,567 rows on
  2026-09-08, and `wc -l` on that file is the authority rather than this sentence.
  Implement something and the file must change in the same commit; regress and it fails the same
  way. A second test, the census, then asks which of those rows an oracle case actually stands
  behind, and floors every number so it cannot shrink quietly.
- **Batteries included.** A minidump loader + function caller (`rdex`), a trace/inspection
  **TUI** (`remu64-tui`, built on ratatui), and a real-binary coverage measurer
  (`remu64-coverage`, driven by `cargo xtask coverage`).

## Architecture

```mermaid
flowchart TB
    subgraph WS["remu64 workspace — the runtime crates<br/>(remu64-coverage and xtask are tooling, not shown)"]
        direction TB
        subgraph CORE["remu64 · core engine"]
            direction TB
            DEC["iced-x86 decoder"]
            ENG["Engine&lt;M, const PS&gt;<br/>Mode64 · Mode32 · Mode16"]
            INSTR["instructions/*<br/>arith · bitwise · control_flow<br/>sse · avx · x87 · strings · system"]
            CPU["CpuState<br/>GPR · XMM/YMM · RFLAGS · x87"]
            F80["f80 · soft 80-bit float<br/>the x87 stack's real width"]
            MEM["MemoryTrait"]
            HOOK["HookManager trait"]
        end
        OWNED["OwnedMemory"]
        COW["CowMemory<br/>read-only base + CoW overlay"]
        subgraph RDEX["rdex · two input formats, two widths"]
            direction TB
            LOAD["MinidumpLoader<br/>+ thread_context · Wow64View"]
            PE["PE loader<br/>pe_image · pe_imports · pe_process"]
            SPACE["AddressSpaceLayout<br/>synthetic TEB + PEB, by architecture"]
            WIN["WindowsEnvironment<br/>174 API shims · INT3 trampolines"]
            CALL["executor<br/>Win64 ABI · Win32 ABI ×4"]
            SYM["PE symbolizer + PDB<br/>(PE32+ only)"]
        end
        TUI["remu64-tui · ratatui TUI"]
        PROTO["remu64-protocol · remote memory"]
    end

    DEC --> ENG
    INSTR --> ENG
    ENG --> CPU
    CPU --> F80
    ENG --> MEM
    ENG --> HOOK
    MEM --> OWNED
    MEM --> COW
    LOAD --> COW
    PE --> OWNED
    LOAD --> SPACE
    PE --> SPACE
    SPACE --> WIN
    WIN --> CALL
    CALL --> CORE
    SYM --> LOAD
    TUI --> CORE
    TUI --> RDEX
    TUI --> PROTO
```

*`remu64-coverage` and `xtask` are tooling and are deliberately not drawn; so are the two
census recorders (`remu64/src/insn_census.rs`, `rdex/src/api_census.rs`), which are off unless
their environment variable is set and exist to answer "what does nothing check?".*

### Crates

| Crate | Role |
|-------|------|
| [`remu64`](remu64) | The engine: CPU state, memory traits, hooks, and instruction semantics split by family under `src/engine/instructions/`. |
| [`rdex`](rdex) | Minidump loader + PE loader + utilities to call functions inside either, at both widths. What is still refused by name rather than answered wrongly is the **64-bit view of a WoW64 process** (it carries no 32-bit register state at all) and PE32 symbolization. |
| [`remu64-tui`](remu64-tui) | Terminal UI for stepping traces and inspecting CPU/memory at any point in time. |
| [`remu64-protocol`](remu64-protocol) | Small binary protocol for remote memory access. |
| [`remu64-coverage`](remu64-coverage) | Disassembles real shipped binaries and executes every distinct encoding in the engine. Not published; run it through `cargo xtask coverage`. |
| [`xtask`](xtask) | The gate runner (`cargo xtask gate` / `coverage` / `funcpeval` / `mutants` / `bench`). Dependency-free, not published. |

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

```bash
cargo build --workspace
cargo test  --workspace          # unit + integration + the differential oracle
cargo clippy --workspace --all-targets
cargo xtask gate                 # preflight, fmt --check, clippy -D warnings, clippy-no-pdb, then the suite
```

**Enable the pre-push hook once per clone:**

```bash
git config core.hooksPath .githooks
```

The hook runs `cargo xtask gate` — `preflight`, then `fmt --check`, then `clippy -D warnings`,
then `clippy-no-pdb`, then the suite with
**every** strict-mode variable set (`REMU64_REQUIRE_*` for host capabilities and
`RDEX_REQUIRE_*` for the `rdex` oracles and censuses; the list is `ORACLE_STRICT_ENV` in
`xtask/src/main.rs`, a test derives it from the sources rather than from this sentence, and it is
the authority — do not hand-count it here, which this sentence itself used to do: it used to
print a total and a split here, and both were a wave out of date) — stopping at the first
failure and naming it. Every oracle gets a strict-mode variable and a `preflight` term, so a
green run cannot mean a skipped oracle; the gate refuses to start on a host that cannot execute
the differential oracle at all — or that lacks a tool a step needs: `cargo-semver-checks` for the
api step, and Python with `pefile` (`pip install pefile==2024.8.26`) for the imphash and Rich-header
legs of `rdex/tests/pe_provenance_host_oracle.rs`, both named by `preflight` with their install line. `git push --no-verify` bypasses it on purpose; skipping it *by
accident* is what it exists to prevent.

- **Toolchain is `stable`** (`rust-toolchain.toml`, which records why the exact pin was
  abandoned and what `stable` moving costs); the workspace MSRV is a separate number,
  `rust-version = "1.98"`, a floor on what this code needs rather than a claim about what is
  installed. This line used to say the toolchain was pinned to 1.98.0, which the file it cites
  had already stopped saying.
- **Tests must run on an x86-64 host with AVX** — the differential oracle JITs the
  instruction under test and runs it on the *host* CPU. Non-AVX / cross-arch hosts skip those cases.

| Env var | Effect |
|---------|--------|
| `REMU64_DIFF_ITERS`, `REMU64_DIFF_SEED` | Fuzz harder / reproduce a failure (deterministic, seeded SplitMix64). The default is **320**, and it is a measurement rather than a round number: `alu_forms` first reaches every flag rule it compares between 97 and 104 draws, `cases::` at exactly 196, and two of the seeds tried leave `sbb al,imm8` without a set `OF` at 256. What pins the *depth* is not this number but the eleven reach tallies on `Harness`, which assert what the draws reached rather than how many there were. |
| `REMU64_REQUIRE_AVX=1` | Turn an AVX host-capability *skip* into a hard failure (use in CI on capable hardware). |
| `REMU64_REQUIRE_AVX512F=1` | Same, for the AVX-512F comparisons. |
| `REMU64_REQUIRE_MODE32=1` | Turn the 32-bit oracle's *skip* into a hard failure. It skips only where the host offers no 32-bit user code segment. |
| `RDEX_REQUIRE_API_CENSUS/CXX_EH_ORACLE/CXX_FIXTURES/DEMANGLE_ORACLE/LOADER_PARITY_ORACLE/MINIDUMP_EXCEPTION_ORACLE/MINIDUMP_ORACLE/MINIDUMP_STREAMS_ORACLE/PE_CERTIFICATES_ORACLE/PE_EXCEPTION_ORACLE/PE_LOAD_ORACLE/PE_PROCESS_ORACLE/PE_RESOURCES_ORACLE/PE_SEEDS_ORACLE/PE_SYMBOLIZER_ORACLE/SEH_ORACLE/SEH32_ORACLE/STRUCTURE_CENSUS/UNWIND_ORACLE/VIRTUAL_UNWIND_ORACLE/WIN32_ABI_ORACLE/WIN32_JOIN_ORACLE/WIN64_ORACLE/WINAPI_ORACLE/WOW64_ORACLE=1` | One per `rdex` oracle or census. Each turns "this host cannot run these comparisons" from a printed skip into a failure naming the missing capability. `cargo xtask gate` sets every one; the count lives in `ORACLE_STRICT_ENV`, not here. |
| `RDEX_REQUIRE_API_CENSUS/APISET_ORACLE/CXX_FIXTURES/DEMANGLE_ORACLE/LOADER_PARITY_ORACLE/MINIDUMP_EXCEPTION_ORACLE/MINIDUMP_ORACLE/MINIDUMP_STREAMS_ORACLE/PE_CERTIFICATES_ORACLE/PE_EXCEPTION_ORACLE/PE_LOAD_ORACLE/PE_PROCESS_ORACLE/PE_RESOURCES_ORACLE/PE_SEEDS_ORACLE/PE_SYMBOLIZER_ORACLE/SEH_ORACLE/SEH32_ORACLE/STRUCTURE_CENSUS/UNWIND_ORACLE/VIRTUAL_UNWIND_ORACLE/WIN32_ABI_ORACLE/WIN32_JOIN_ORACLE/WIN64_ORACLE/WINAPI_ORACLE/WOW64_ORACLE=1` | One per `rdex` oracle or census. Each turns "this host cannot run these comparisons" from a printed skip into a failure naming the missing capability. `cargo xtask gate` sets every one; the count lives in `ORACLE_STRICT_ENV`, not here. |
| `RDEX_REQUIRE_API_CENSUS/CXX_FIXTURES/DEMANGLE_ORACLE/LOADER_PARITY_ORACLE/MINIDUMP_EXCEPTION_ORACLE/MINIDUMP_ORACLE/MINIDUMP_STREAMS_ORACLE/PE_CERTIFICATES_ORACLE/PE_EXCEPTION_ORACLE/PE_LOAD_ORACLE/PE_PROCESS_ORACLE/PE_PROVENANCE_ORACLE/PE_RESOURCES_ORACLE/PE_SEEDS_ORACLE/PE_SYMBOLIZER_ORACLE/RTTI_ORACLE/SEH_ORACLE/SEH32_ORACLE/STRUCTURE_CENSUS/UNWIND_ORACLE/VIRTUAL_UNWIND_ORACLE/WIN32_ABI_ORACLE/WIN32_JOIN_ORACLE/WIN64_ORACLE/WINAPI_ORACLE/WOW64_ORACLE=1` | One per `rdex` oracle or census. Each turns "this host cannot run these comparisons" from a printed skip into a failure naming the missing capability. `cargo xtask gate` sets every one; the count lives in `ORACLE_STRICT_ENV`, not here. |
| `REMU64_REQUIRE_AVX2/FMA/SSE42/AVX512VL/AVX512BW/AVX512DQ/PCLMULQDQ/VPCLMULQDQ/ADX/BMI1/BMI2/SHA/AES/VAES/CMPXCHG16B/HANDWRITTEN_CENSUS=1` | The same, per host feature (and, for `HANDWRITTEN_CENSUS`, per the sibling test binaries the census re-runs). `cargo xtask gate` sets all of them; a CPU-capability skip is never silent under it. |
| `REMU64_ISA_SURFACE_BLESS=1` | Regenerate `remu64/tests/isa_surface.expected` after a deliberate change to what dispatches. |

```bash
# example: hammer the oracle
REMU64_DIFF_ITERS=200000 cargo test -p remu64 --test differential
```

### Building for the host CPU: measured, opt-in, and not `target-cpu=native`

remu64 builds for generic x86-64 and **that is the default on purpose**. A binary built with
`+avx2` does not run on a host without AVX2: it dies with `#UD` at whatever point LLVM happened to
put the first wide instruction, not at load, which is the same hazard as advertising an
instruction family through CPUID before it is implemented. Nothing here is in `.cargo/config.toml`,
so nobody gets it by accident.

If you know your host, the opt-in is worth about **2-3% on the interpreter loop**:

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

**`-C target-cpu=native` is the flag to reach for and it is the wrong one here.** On the same
host, over 20 paired rounds, it bought nothing on `hot_loop` (0.999, 12/20) and was ~2% *slower*
on `straight_line` (1.020, winning 4/20). On this part it turns on AVX-512 — which remu64 refuses
to *emulate* by feature — and pays for it in frequency rather than in throughput.

The gain is **not** the packed handlers being autovectorised: `hot_loop` is `inc rax; inc rbx;
jmp -8`, with no lane, no memory operand and no float in it, and it is the workload that moved
most. What changes is global codegen — three-operand VEX encodings for scalar work, and wider
inlined `memcpy`.

**It changes no answer.** `cargo xtask gate` is green under both flag sets, with the same tree
digest and the same 2594 passing tests as the generic build, `isa_surface.expected` byte-identical;
and the differential oracle was additionally run at `REMU64_DIFF_ITERS=20000` (62x the gate's
default) under each, 516 cases, zero failures. That check is the point of the exercise rather than
a formality: this engine's floating-point handlers are compared against silicon bit for bit, and a
single contracted multiply-add would be a defect wearing a speedup's clothes.

## How the differential oracle works

Hand-written tests written by the same person who wrote the implementation share blind
spots (an ADC carry-out bug once survived a full green suite). The oracle removes that
class of bug structurally by using the **host CPU as the source of truth**:

```mermaid
flowchart LR
    SEED["seeded RNG<br/>machine state"] --> ST["encoded instruction"]
    ST --> REMU["remu64 executes"]
    ST --> HOST["host CPU executes<br/>(JIT stub)"]
    REMU --> CMP{compare<br/>regs · flags · mem}
    HOST --> CMP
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
many cases, and how many `CODE32` rows have a case of their own (<!-- census:mode32_tests -->59<!-- /census --> / <!-- census:mode32_cases -->665<!-- /census --> / <!-- census:code32_covered -->584<!-- /census --> of <!-- census:code32_total -->2267<!-- /census --> on
<!-- census:differential_census_measured -->2026-09-23<!-- /census -->); the rest is twin-covered, which the census defines and floors separately. Everything
twin-covered is the *same* handler, proven in 64-bit mode and then probed in both modes from
identical state — real evidence for the arithmetic, and evidence for what the modes do
differently only where the probe can reach it. That was closed on 2026-09-17
([X9](docs/plans/production.md)): every uncovered `CODE32` row is twin-covered or names its
exemption; the residue is **0**. What remains is H7 in
[docs/plans/hardening.md](docs/plans/hardening.md): the twin rule is blind to what the SDM defines
differently "in 64-bit mode", and those families are run in the mode one by one.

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

On **<!-- census:differential_census_measured -->2026-09-23<!-- /census -->** the census answered **CODE64: <!-- census:code64_covered -->2283<!-- /census --> covered / <!-- census:code64_uncovered -->0<!-- /census --> uncovered / <!-- census:code64_exempt -->135<!-- /census --> named exemptions
of <!-- census:code64_total -->2418<!-- /census -->**, and **CODE32: <!-- census:code32_covered -->584<!-- /census --> covered / <!-- census:code32_twin_covered -->1551<!-- /census --> twin-covered / <!-- census:code32_exempt -->132<!-- /census --> exempt / <!-- census:code32_residue -->0<!-- /census --> residue of <!-- census:code32_total -->2267<!-- /census -->**. That snapshot is carried here to say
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
- **`pe_symbolizer` is PE32+ only**, and separate from the loader: it reads symbols out of memory
  something else already mapped, and refuses anything whose optional header is not `0x20b`
  (`"Not PE_64BIT"`). Loading a PE32 image was item **X6** and is done; symbolizing one is not
  covered by it.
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

**Every figure below is printed by a command, and the command is named beside it.** They are a
snapshot taken on **2026-09-18**; nothing here is maintained by hand, and if this table and the
tool disagree, the tool is right. That rule is not decoration — a stale number copied into a
document is the specific defect this project has been bitten by more than once.

```mermaid
flowchart LR
    P1["Phase 1<br/>64-bit ISA<br/>■■■■■■■■■■ done"]
    P2["Phase 2<br/>PE images<br/>■■■■■■■■■■ done"]
    P3["Phase 3<br/>32-bit process layer<br/>■■■■■■■■■■ done"]
    P4["Phase 4<br/>performance<br/>■■■■■■■□□□ P4.0–P4.2 + H9 done; 3B long-term items open"]
    P5["Phase 5<br/>product<br/>■■■■□□□□□□ partial"]
    P1 --> P2 --> P3 --> P4 --> P5
```

| What | Measured | Ready | Printed by |
|---|---|---|---|
| **64-bit ISA vs silicon** | <!-- census:code64_covered -->2283<!-- /census --> covered · <!-- census:code64_uncovered -->0<!-- /census --> uncovered · <!-- census:code64_exempt -->135<!-- /census --> argued exemptions of <!-- census:code64_total -->2418<!-- /census --> | `██████████` <!-- census:code64_accounted_pct -->100.0<!-- /census -->% accounted (<!-- census:code64_covered_pct -->94.4<!-- /census -->% covered, <!-- census:code64_exempt_pct -->5.6<!-- /census -->% argued) | `cargo test -p remu64 --test differential census -- --nocapture` |
| **32-bit ISA vs silicon** | <!-- census:code32_covered -->584<!-- /census --> covered · <!-- census:code32_twin_covered -->1551<!-- /census --> twin-covered · <!-- census:code32_exempt -->132<!-- /census --> exempt · **<!-- census:code32_residue -->0<!-- /census --> residue** of <!-- census:code32_total -->2267<!-- /census --> | `██████████` <!-- census:code32_accounted_pct -->100.0<!-- /census -->% accounted (<!-- census:code32_covered_or_twin_pct -->94.2<!-- /census -->% covered-or-twin, <!-- census:code32_exempt_pct -->5.8<!-- /census -->% argued) | same command |
| **The 2×2 deliverable** | 4 of 4 cells load *and* run a function | `██████████` 100% of cells | `cargo test --workspace` (the `*_oracle` binaries) |
| **PE and minidump structures** | <!-- census:pe_classified -->12<!-- /census --> of <!-- census:pe_directories -->16<!-- /census --> data directories and <!-- census:stream_classified -->18<!-- /census --> of <!-- census:stream_types -->22<!-- /census --> stream types read, compared or refused by name | `██████████` <!-- census:pe_ignored -->0<!-- /census --> directories and <!-- census:stream_ignored -->0<!-- /census --> streams present in real input and ignored | `RDEX_REQUIRE_STRUCTURE_CENSUS=1 cargo test -p rdex --test structure_census -- --nocapture` |
| **rdex Windows API shims** | <!-- census:api_population -->185<!-- /census --> registered · <!-- census:api_called_unnamed -->0<!-- /census --> called-only-by-a-binary-that-never-names-them · <!-- census:api_never_called -->18<!-- /census --> called by nothing | `█████████░` <!-- census:api_called_pct -->90.3<!-- /census -->% | `RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex --test api_census` |
| **Public API documented** | 0 undocumented public items in all four crates, and in `rdex` built without its optional dependency | `██████████` 100% | `cargo rustc -p <crate> --lib -- -W missing_docs` |
| **Real shipped binaries** | 85.8% of distinct x64 encodings execute, 85.5% of x86; 99.84% of all instructions counted | `████████░░` see note | `cargo xtask coverage` — **a different denominator** |
| **Function starts vs. PDB ground truth** | FuncPEval x64 (543,564 starts): precision **0.970**, recall **0.993** · x86 (549,256): precision 0.942, recall 0.347 as starts, plus a 232,663-offer candidate tier at 0.998 precision | `█████████░` see note | `cargo xtask funcpeval --corpus <FuncPEval>` — dated, off-line, **not a gate step** |
| **Instruments audited** | 95 of 129 probed by injection | `███████░░░` 73.6% | `.superpowers/sdd/production/task-64-report.md` §7 |
| **Mutation coverage** | 8 of 8 files in scope measured · 2615 mutants · 426 survivors, every one named and argued; 31 of the engine's 39 files are outside the scope and priced | `██████████` 100% of scope (8 of 39 files) | `cargo xtask mutants --recheck` |
| **Hand-written checks** | <!-- census:handwritten_unchecked -->1892<!-- /census --> of <!-- census:handwritten_population -->2264<!-- /census --> oracle-uncovered rows are run by no hand-written test (<!-- census:handwritten_binaries -->124<!-- /census --> binaries, <!-- census:handwritten_encodings -->1142<!-- /census --> encodings) | `██░░░░░░░░` <!-- census:handwritten_checked_pct -->16.4<!-- /census -->% | the census command above |

**Read the last three rows as the honest ones.** The first five say what has been proven; these
say what has not been *asked*. Every number in a census row — the ISA rows, the structures row, the
shims row, the hand-written row — is an HTML-comment `census:key` marker over
`remu64/tests/census.recorded`, which the census that prints the number writes under its `BLESS`
variable (`REMU64_CENSUS_BLESS=1`, `RDEX_CENSUS_BLESS=1`) and checks on every other run; `cargo test
-p xtask` holds the markers to the record, so a cell here cannot outlive its measurement. In
particular:

- **"Instruments audited" is the count of measuring mechanisms that were made to fail on purpose.**
  Of the 55 probed in the first pass, five could pass while measuring nothing — including the
  entire `rdex` oracle surface, which reported `ok` with all strict variables set. 34 remain
  unprobed.
- **Mutation coverage is the strongest available test of "can these tests fail at all"**, and every
  file in scope has now been run — `packed_misc.rs` alone took 11 h 11 m for its 587
  mutants. What the row does *not* say is that the scope is the whole engine: it is eight of 39
  files, and `remu64/tests/mutants.recorded` names all 39 with the price of each unmeasured one.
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
  field, so **no comparison with a published F1 is claimed**. `rdex/tests/funcpeval.recorded`
  carries the date, the corpus revision, every figure, and what the numbers do not say.
- **Everything is measured against one host.** Every oracle's reference is this machine's CPU and
  this machine's Windows, and several argued exemptions rest on that explicitly. "Hardware-verified"
  here means *this* hardware.

## Roadmap

Correctness-first, staged, with a **test gate on every task**.

- [docs/plans/production.md](docs/plans/production.md) — **start here.** The ordering, and what
  "done" means per crate. It also carries the six rules that actually find the bugs here, each
  earned by a specific finding: a list is never the authority, ask by execution; the reference
  must sit outside the implementation; a green test is not evidence until it has been broken.
- [DOREALIZATSIYA.md](DOREALIZATSIYA.md) — the operational entry for the hardening work (VectRE
  contract, stop-list, session journal); [docs/plans/hardening.md](docs/plans/hardening.md) is its
  queue (H7–H9); [docs/VECTRE-HANDOFF.md](docs/VECTRE-HANDOFF.md) — what the consumer was told.
- [docs/ROADMAP.md](docs/ROADMAP.md) — ISA and performance detail.
- [docs/plans/dual-architecture.md](docs/plans/dual-architecture.md) — 32-bit, PE loading, and
  the devirtualization workbench.
- [docs/research/2026-09-02-real-binary-coverage.md](docs/research/2026-09-02-real-binary-coverage.md)
  — the study that first turned "every instruction a modern compiler emits" into a number, and
  the method behind it. It is **dated**: its figures are the tree of 2026-09-02, corrected in
  place where later work falsified them. The live numbers come from `cargo xtask coverage`.

## Credits

- Original author: [@trumank](https://github.com/trumank) — [`trumank/remu64`](https://github.com/trumank/remu64).
- This fork is maintained by [@Platon7788](https://github.com/Platon7788), with correctness
  work developed with the help of Claude.

## License

Dual-licensed under either of:

- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)

at your option.
