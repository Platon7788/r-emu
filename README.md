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
- **Modern vector ISA.** SSE, SSE2, SSE3, SSSE3, SSE4.1/4.2, AVX and AVX2 (256-bit).
  Measured against 59 shipped Windows and Rust binaries: **99.81% of 66.8M real instructions
  execute**, and 15 of the 59 contain nothing remu64 refuses.
- **AVX-512 is refused, on purpose, and that is the feature.** An EVEX encoding decodes to the
  same mnemonic as its VEX sibling, so a naive dispatcher runs it on the VEX handler and ignores
  the opmask — a wrong vector, silently. remu64 checks what an encoding *carries* against what
  the handler *models* and refuses the difference by name. Only `VPXORQ` models an opmask today;
  everything else halts rather than guessing.
- **Pluggable memory.** `Engine` is generic over a `MemoryTrait`, so you can back it with
  fully-owned pages (`OwnedMemory`, Unicorn-style) or a read-only base with a
  copy-on-write overlay (`CowMemory`, used by the minidump loader). Page size is a `const` generic.
- **Ergonomic hooks.** Instrumentation is a Rust trait (`HookManager`), not a C callback.
- **Verified against hardware, in both modes.** A differential-fuzzing oracle runs the *same*
  encoded instruction on remu64 and on the host CPU and compares registers, flags and memory —
  and for 32-bit mode it does so by far-jumping the host into a compatibility-mode code segment,
  so `EngineMode::Mode32` is checked against silicon rather than against hand-written expectations.
- **Coverage is a checked fact, not a claim.** `remu64/tests/isa_surface.expected` records how the
  engine answers **every** encoding in the claimed instruction set, in both modes. Implement
  something and the file must change in the same commit; regress and it fails the same way.
- **Batteries included.** A minidump loader + function caller (`rdex`) and a trace/inspection
  **TUI** (`remu64-tui`, built on ratatui).

## Architecture

```mermaid
flowchart TB
    subgraph WS["remu64 workspace"]
        direction TB
        subgraph CORE["remu64 · core engine"]
            direction TB
            DEC["iced-x86 decoder"]
            ENG["Engine&lt;M, const PS&gt;"]
            INSTR["instructions/*<br/>arith · bitwise · control_flow<br/>sse · avx · x87 · strings · system"]
            CPU["CpuState<br/>GPR · XMM/YMM · RFLAGS · x87"]
            MEM["MemoryTrait"]
            HOOK["HookManager trait"]
        end
        OWNED["OwnedMemory"]
        COW["CowMemory<br/>read-only base + CoW overlay"]
        subgraph RDEX["rdex"]
            LOAD["MinidumpLoader"]
            SYM["PE symbolizer + PDB"]
        end
        TUI["remu64-tui · ratatui TUI"]
        PROTO["remu64-protocol · remote memory"]
    end

    DEC --> ENG
    INSTR --> ENG
    ENG --> CPU
    ENG --> MEM
    ENG --> HOOK
    MEM --> OWNED
    MEM --> COW
    LOAD --> COW
    RDEX --> CORE
    TUI --> CORE
    TUI --> RDEX
    TUI --> PROTO
```

### Crates

| Crate | Role |
|-------|------|
| [`remu64`](remu64) | The engine: CPU state, memory traits, hooks, and instruction semantics split by family under `src/engine/instructions/`. |
| [`rdex`](rdex) | Minidump loader + utilities to call functions inside a dump (PE/PDB symbolization). |
| [`remu64-tui`](remu64-tui) | Terminal UI for stepping traces and inspecting CPU/memory at any point in time. |
| [`remu64-protocol`](remu64-protocol) | Small binary protocol for remote memory access. |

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

```rust
use remu64::hooks::HookManager;
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, Permission, Register};

struct MyHooks;

impl<M: MemoryTrait> HookManager<M> for MyHooks {
    fn on_code(&mut self, engine: &mut Engine<M>, address: u64, _size: usize) -> remu64::Result<()> {
        println!("exec @ {:#x}, RAX = {:#x}", address, engine.reg_read(Register::RAX));
        Ok(())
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

See more in [`remu64/examples`](remu64/examples) and [`rdex/examples`](rdex/examples).

## Build & test

```bash
cargo build --workspace
cargo test  --workspace          # unit + integration + the differential oracle
cargo clippy --workspace --all-targets
cargo xtask gate                 # fmt --check, clippy -D warnings, then the suite
```

**Enable the pre-push hook once per clone:**

```bash
git config core.hooksPath .githooks
```

The hook runs `cargo xtask gate` — `fmt --check`, then `clippy -D warnings`, then the suite
with `REMU64_REQUIRE_AVX=1`, `REMU64_REQUIRE_MODE32=1` and `RDEX_REQUIRE_WIN64_ORACLE=1` —
stopping at the first failure
and naming it. It refuses to start on a host that cannot execute the differential oracle,
because a green run that quietly skipped the oracle is exactly what this project must not
believe. `git push --no-verify` bypasses it on
purpose; skipping it *by accident* is what it exists to prevent.

- **Toolchain is pinned to Rust 1.98.0** (`rust-toolchain.toml`); the workspace MSRV is `1.98`.
- **Tests must run on an x86-64 host with AVX** — the differential oracle JITs the
  instruction under test and runs it on the *host* CPU. Non-AVX / cross-arch hosts skip those cases.

| Env var | Effect |
|---------|--------|
| `REMU64_DIFF_ITERS`, `REMU64_DIFF_SEED` | Fuzz harder / reproduce a failure (deterministic, seeded SplitMix64). |
| `REMU64_REQUIRE_AVX=1` | Turn an AVX host-capability *skip* into a hard failure (use in CI on capable hardware). |
| `REMU64_REQUIRE_AVX512F=1` | Same, for the AVX-512F comparisons. |
| `REMU64_REQUIRE_MODE32=1` | Turn the 32-bit oracle's *skip* into a hard failure. It skips only where the host offers no 32-bit user code segment. |
| `RDEX_REQUIRE_WIN64_ORACLE=1` | Turn the Win64 ABI oracle's non-x86-64 *skip* into a hard failure (`rdex/tests/win64_abi_oracle.rs`). |

```bash
# example: hammer the oracle
REMU64_DIFF_ITERS=200000 cargo test -p remu64 --test differential
```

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
SSE2, scalar/packed floating point, x87, and 256-bit AVX. See
[`remu64/tests/differential`](remu64/tests/differential).

**32-bit mode is held to the same standard.** The obvious reading is that it cannot be — the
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

`EngineMode::Mode16` is **not** covered and cannot be by this route — an exhaustive scan of every
user-reachable descriptor on this host found no 16-bit code segment. That is why it is documented
rather than built out: `Mode16` decodes 16-bit code with a 2-byte stack slot and 16-bit addresses
**on a flat address space, with no real-mode segmentation**. Loading a segment register sets its
selector and not its base, so `DS:[BX]` resolves to `BX`. See the `EngineMode` docs, and the crate
docs' "What this emulator does not model", which also covers MMX and the descriptor queries
(`LAR`/`LSL`/`VERR`/`VERW`/`STR`).

## Roadmap

Correctness-first, staged, with a **test gate on every task**.

- [docs/plans/production.md](docs/plans/production.md) — **start here.** The ordering, and what
  "done" means per crate. It also carries the six rules that actually find the bugs here, each
  earned by a specific finding: a list is never the authority, ask by execution; the reference
  must sit outside the implementation; a green test is not evidence until it has been broken.
- [docs/ROADMAP.md](docs/ROADMAP.md) — ISA and performance detail.
- [docs/plans/dual-architecture.md](docs/plans/dual-architecture.md) — 32-bit, PE loading, and
  the devirtualization workbench.
- [docs/research/2026-09-02-real-binary-coverage.md](docs/research/2026-09-02-real-binary-coverage.md)
  — the coverage measurement the numbers above come from, and how to retake it.

## Credits

- Original author: [@trumank](https://github.com/trumank) — [`trumank/remu64`](https://github.com/trumank/remu64).
- This fork is maintained by [@Platon7788](https://github.com/Platon7788), with correctness
  work developed with the help of Claude.

## License

Dual-licensed under either of:

- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)

at your option.
