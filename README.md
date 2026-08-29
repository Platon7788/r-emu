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
toolchain, no linking headaches. It implements the modern **AVX / AVX-512** instructions
that Unicorn's older QEMU core is missing (the ones you hit the moment a real Windows
binary calls `memcpy`), and it does so behind a small, hackable, trait-based API.

> **Origin.** remu64 was originally hacked together over a weekend by
> [@trumank](https://github.com/trumank). This is a continued fork: the upstream project
> went quiet, so work here is focused on **correctness** — every instruction is measured
> against real silicon by a differential oracle (see below).

## Highlights

- **Pure Rust.** Decoding via [`iced-x86`](https://crates.io/crates/iced-x86); zero native dependencies.
- **Modern vector ISA.** SSE/SSE2/SSE4, AVX/AVX2 (256-bit) and AVX-512F (EVEX opmasks, embedded broadcast).
- **Pluggable memory.** `Engine` is generic over a `MemoryTrait`, so you can back it with
  fully-owned pages (`OwnedMemory`, Unicorn-style) or a read-only base with a
  copy-on-write overlay (`CowMemory`, used by the minidump loader). Page size is a `const` generic.
- **Ergonomic hooks.** Instrumentation is a Rust trait (`HookManager`), not a C callback.
- **Verified against hardware.** A differential-fuzzing oracle runs the *same* encoded
  instruction on remu64 and on the host CPU and compares registers, flags and memory.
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
with `REMU64_REQUIRE_AVX=1` and `RDEX_REQUIRE_WIN64_ORACLE=1` — stopping at the first failure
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

Coverage spans the 64-bit integer core, the full shift/rotate family, conditional
branches for all 16 condition codes, near control flow (CALL/RET/indirect), REP string
ops, packed-integer SSE2, scalar/packed floating point, x87, and 256-bit AVX. See
[`remu64/tests/differential`](remu64/tests/differential).

## Roadmap

Where remu64 is headed — staged, correctness-first, with a **test gate on every task** —
is tracked in [docs/ROADMAP.md](docs/ROADMAP.md).

## Credits

- Original author: [@trumank](https://github.com/trumank) — [`trumank/remu64`](https://github.com/trumank/remu64).
- This fork is maintained by [@Platon7788](https://github.com/Platon7788), with correctness
  work developed with the help of Claude.

## License

Dual-licensed under either of:

- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
- Apache License 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)

at your option.
