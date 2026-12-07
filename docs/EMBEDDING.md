# Embedding remu64 and rdex

For an external client with an empty Cargo home, build the [offline integration
kit](DEVELOPMENT.md#offline-integration-kit). It contains the packaged core, its
locked runtime dependencies and a standalone caller; it does not modify VectRE.
From the extracted kit's `host/` directory, run the same cumulative-budget
example offline, without adding any source files:

```text
cargo +stable --config ../engine-kit/.cargo/config.toml run --locked --offline --example cumulative_budget
```

In both Mode32 and Mode64 the client distinguishes an ordinary slice stop
from an exhausted cumulative limit, then resumes from the saved RIP after
raising the limit. The final register is 42 and exactly three instructions retire.

Use **rdex** to call a Windows function from a PE or a captured process. Use
**remu64** directly if you supply the CPU state, memory and stop conditions.
This is the contract of the emulator checkout, not validation of an external
application. The [detailed handoff](VECTRE-HANDOFF.md) records individual APIs
and migrations; [CLAIMS.md](CLAIMS.md) gives the limits of the ISA and oracle evidence.
The [integration status](REMU64-INTEGRATION-STATUS.md) is a superseded record of
the changes qualified up to 2026-12-02.

## Distinguish a scheduling slice from a cumulative limit

Run the [standalone core client](../examples/remu64-downstream/examples/cumulative_budget.rs)
from this checkout:

```console
cargo run --locked --offline --manifest-path examples/remu64-downstream/Cargo.toml --example cumulative_budget
```

A one-instruction slice returns `Ok(RunStop::InstructionLimit)`. Starting
again on the same engine does **not** replenish its cumulative allowance:
the client gets `BudgetExhausted { limit: 2, spent: 2, .. }` with EAX still
41. It extends the absolute ceiling to three with `set_budget` and resumes
from the saved RIP. In both guest modes the final stop is `Until`, EAX is
42, and exactly three instructions have retired. Use a fresh epoch setter
only when you actually intend to discard the previous counter.

## Transfer the standalone core and its test client

Use this route when the host supplies guest memory and registers and needs
`remu64`, not `rdex`. The builder needs a clean, pinned checkout, stable Rust,
Git, tar, and a Cargo cache populated for the packaging and client commands.
The receiving machine needs the toolchain and target linker, **not** that cache.

From the checkout root in PowerShell 7.4+, set `$stage` to an absolute path
that does not exist yet (for example, `$stage = Join-Path $PWD 'target/core-export'`).
A failed build leaves its staging directory for inspection; use a new path for
a new attempt.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (-not [IO.Path]::IsPathFullyQualified($stage)) { throw 'Use an absolute staging path' }
$null = New-Item -ItemType Directory -Path $stage
$kit = Join-Path $stage 'kit'
$build = Join-Path $stage 'build'
$null = New-Item -ItemType Directory -Path "$kit/remu64", "$kit/.cargo"

cargo +stable package --locked --offline -p remu64 --target-dir $build
$crate = @(Get-ChildItem -LiteralPath "$build/package" -Filter 'remu64-*.crate' -File)
if ($crate.Count -ne 1) { throw 'Expected one packaged core' }
tar -xf $crate[0].FullName -C "$kit/remu64" --strip-components=1
$rev = (git rev-parse HEAD).Trim()
$vcs = Get-Content -LiteralPath "$kit/remu64/.cargo_vcs_info.json" -Raw | ConvertFrom-Json
if ($vcs.git.sha1 -ne $rev -or $vcs.git.dirty) { throw 'Packaged core does not match HEAD' }

git archive --format=tar "--output=$stage/client.tar" $rev examples/remu64-downstream
tar -xf "$stage/client.tar" -C $kit
cargo +stable vendor --locked --offline --versioned-dirs --manifest-path examples/remu64-downstream/Cargo.toml "$kit/sources"
@('[source.crates-io]', 'replace-with = "bundled"', '[source.bundled]', 'directory = "sources"') |
    Set-Content -LiteralPath "$kit/.cargo/config.toml" -Encoding ascii
```

Transfer **only `kit/`**, including its hidden `.cargo/` directory. The client
manifest, lockfile and example sources are unchanged: their relative paths
now lead to the packaged library and its tests. On the receiving machine
run **from the kit directory** so Cargo finds the source replacement:

```powershell
$client = 'examples/remu64-downstream/Cargo.toml'
cargo +stable run --locked --offline --manifest-path $client --example cumulative_budget
cargo +stable test --locked --offline --manifest-path $client --tests
```

The example finishes with `eax=42 retired=3` in both guest modes. For a host
application, point its `remu64` path dependency at the transferred `remu64/`.
The supplied sources cover the example client's locked graph only: keep the
host application's own lockfile and vendor its full graph if it must work offline.
The following deployment instructions are for **rdex**.

## Build and deploy

Pin the **full Git revision** of this checkout. Keep its workspace layout,
including both vendored demanglers. For a sibling Rust project the dependency is:

```toml
[dependencies]
rdex = { path = "../remu64/rdex", default-features = false }
```

The source checkout is the tested deployment path, not a promise that crates.io
has published this revision. Use stable Rust (workspace MSRV 1.100, edition 2024)
and a target linker. Use the consumer's own Cargo.lock: in the in-repository
[ordinary client](../examples/rdex-downstream/Cargo.toml) it is separate from the
workspace lock. Fetch locked dependencies before going offline. An offline run
with an empty cache is not an emulator failure.

### Build the example consumer without a registry cache

Keep the full checkout, including its two in-tree demanglers. To transfer the
other dependency sources, start in a **new, empty staging directory** on the
preparation machine. In PowerShell 7, set `$manifest` to the absolute path of
`examples/rdex-downstream/Cargo.toml` in that checkout. The preparation
machine must already have the locked sources available to Cargo.

```powershell
$rules = cargo +stable vendor --locked --offline --versioned-dirs --manifest-path $manifest sources
if ($LASTEXITCODE -ne 0) { throw 'Could not stage the locked consumer sources' }
New-Item -ItemType Directory .cargo -ErrorAction Stop | Out-Null
$rules | Set-Content -LiteralPath .cargo/config.toml -Encoding utf8
```

Transfer **both** `sources/` and `.cargo/config.toml` together. Keep the full
configuration Cargo printed: the default profile needs a replacement for
the pinned Git PDB dependency as well as one for crates.io. Do not replace
the checkout's own `vendor/` directory or the application's lockfile.

On the build machine, set `$manifest` to the matching checkout's manifest.
**Run from the transferred staging directory** so Cargo discovers its
configuration; passing `--manifest-path` does not change that directory.
With the toolchain and linker installed, either profile can build offline:

```powershell
cargo +stable build --locked --offline --manifest-path $manifest --lib
cargo +stable build --locked --offline --manifest-path $manifest --lib --features rdex-defaults
```

These commands verify the checked-in example consumer. For an application
with its own manifest, prepare from **its** locked graph instead: even the
same rdex revision can resolve different transitive versions.

| Cargo selection | What changes |
|---|---|
| `remu64` | Core CPU/memory API; no crate feature switches for guest bitness or vector instruction sets. |
| `rdex`, defaults disabled | Library, PE/dump readers and executor; sequential processing, no PDB reader or CLI. |
| `rdex/default` | Enables `pdb-symbols`, `parallel` and `cli`. |
| `rdex/pdb-symbols` | PDB symbolication; the optional PDB crate is pinned by Git revision. Basic PE exports do not require this. |
| `rdex/parallel` | Rayon-backed processing where supported; not parallel execution of one guest CPU. |
| `rdex/cli` | Makes the command-line target buildable when selected and enables its argument parser. Depending on the library does not install the CLI. |
| `rdex/serde` | Serde derives on supported result types; not a serialization guarantee for every type. |
| `rdex/emulate` | Opt-in `rdex::emulate`: run one function on chosen inputs and see what it did. |
| `rdex/oracle` | Opt-in function-probe API, including its cancellation path; not required by ordinary function calls. |

Do not confuse host and guest requirements. These consumer checks run on
Windows x64 with the MSVC Rust toolchain. The complete acceptance pack also
uses Python 3 and MSVC x86 **and** x64 C/C++ fixture tools. The native
differential/strict gate has additional host CPU requirements; a successful
library build on another host is not evidence of that gate passing.

## Choose the guest mode and ABI

| Input | Use | Boundary |
|---|---|---|
| 64-bit Windows PE / x64 dump context | `execute_win64_function_with_registers` for fixed calls; `execute_win64_variadic_function_with_registers` for a variadic prototype (each carries RAX and XMM0 only in a completed outcome) | Name the return convention. Use the floating or aggregate reader when applicable, not an integer register by default. |
| 32-bit Windows PE / x86 dump context | `execute_win32_function_with_outcome` and a known `Abi`: `Cdecl32`, `Stdcall32`, `Thiscall32`, or `Fastcall32` | Pass Win32 arguments and the correct stack cleanup convention. x64 is **not** a Win32 ABI. |
| WOW64 capture | Choose the captured context of the required width | The native view is not the 32-bit thread state. Cross-mode execution is not supplied by switching the ABI argument. |
| ARM64 Windows image/context | Not an executable guest in rdex | Refused, not coerced to x64. |
| Raw CPU, no Windows loader | `EngineMode::Mode16`, `Mode32`, or `Mode64` | Mode16 uses a flat address space, not a real-mode machine. Mode32/64 do not imply a complete CPU, OS or full ISA coverage. |

CPUID does not advertise AVX-512. Refusal is by feature, not by encoding prefix:
for example, ZMM operands are refused, but a plain unmasked EVEX.128 VADDPS
can run with the same result as its VEX counterpart. Supported AVX/AVX2
operations do not imply all encodings work. Where only masked SIMD exceptions are supported, opt into
`set_require_masked_simd(true)` for a typed refusal. That is not delivery of an
architectural floating-point trap.

## Call a scalar and a structure-returning function

Supply a `PeProcess` or `MinidumpLoader` as the process, and the **guest virtual
addresses** of functions whose prototypes you know. This example's first
function returns a C `uint32_t`; its second returns a three-byte structure
via a hidden pointer. The Win32 fixture uses cdecl. These leaf functions need no
imports, simulated Windows services, or synthesized pages.

Read the width in the prototype: on Win64 the unused high bits of a narrow
return register are unspecified ([Microsoft x64 ABI, return values](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170#return-values)).
Keep the entire RAX for a `uint64_t` or a Win64 pointer, not for a `uint32_t`.

```rust
use rdex::{Abi, FunctionExecutor, ProcessArchitecture, ProcessTrait, ReturnKind};

fn read_pair(
    process: &dyn ProcessTrait, scalar_va: u64, struct_va: u64,
) -> Result<(u32, [u8; 3]), Box<dyn std::error::Error>> {
    let mut exec = FunctionExecutor::new(process)?;
    exec.enable_tracing(false);
    let arch = process.get_architecture();
    let scalar = match arch {
        ProcessArchitecture::X86 => exec.execute_win32_function_with_outcome(
            scalar_va, Abi::Cdecl32, vec![], ReturnKind::InRegister,
        )?.require_return()?.eax,
        ProcessArchitecture::X64 => exec.execute_win64_function_with_registers(
            scalar_va, vec![], ReturnKind::InRegister,
        )?.require_return()?.rax as u32,
        ProcessArchitecture::Arm64 => return Err("unsupported guest".into()),
    };

    exec.reset_call_stack();
    let mut bytes = [0; 3];
    let kind = ReturnKind::ViaHiddenPointer { size: bytes.len() };
    if arch == ProcessArchitecture::X86 {
        exec.execute_win32_function_with_outcome(struct_va, Abi::Cdecl32, vec![], kind)?
            .require_return()?;
    } else {
        exec.execute_function_with_return_outcome(struct_va, vec![], kind)?
            .require_return()?;
    }
    exec.read_return_struct_into(&mut bytes)?;
    Ok((scalar, bytes))
}
# for x86 in [true, false] {
#     let (image, scalar, aggregate) = rdex_downstream_smoke::example_image(x86);
#     assert_eq!(read_pair(&image, scalar, aggregate)?, (42, [7, 8, 9]));
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

Read outputs only after the corresponding call reaches its return address. A register return has
no hidden result slot. An absent slot or a wrong buffer length leaves the
buffer unchanged; after a guest memory read error discard its contents.
`reset_call_stack` resets the call-site SP, not the memory overlay.
`reset_for_reuse` drops the overlay and invalidates published outputs; it is
not a complete CPU reset. Use a fresh worker if `requires_discard()` is true.

### Distinguish a returned value from an early stop

Use the `*_outcome` method for your guest ABI for direct integration,
whether or not you opt in to the `stop_on_declined` policy. Do not infer
completion from the absence of an error or by reading CPU registers:

- `FunctionCallOutcome::ReachedReturnAddress(_)` means the invocation
  reached its return sentinel; it is not proof of which instruction did so.
  At this point the matching return-value reader or Win32 outcome may be used.
  The Win64 `*_with_registers` calls carry RAX and XMM0 in this variant, so
  the type says the value is a return value.
- `FunctionCallOutcome::StoppedEarly { rip }` gives the observed guest IP.
  Do not consume registers or memory as a returned value. They are diagnostic
  state; hidden-result and FString addresses are not published for this call.
- `Err(..)` is still an error, not a clean stop. Include a wildcard in matches
  outside rdex because the outcome enum is non-exhaustive.

If the caller needs a completed value or an error, call `require_return()`
on the outcome, as in the examples. It converts a clean early stop into a typed
`FunctionStoppedEarly` error, preserving RIP. The shorter call methods now
apply the same rule internally: callers that used `Ok` to collect declined
pages should switch to `*_outcome` and inspect the `StoppedEarly` branch.

See [the scoped execution audit](EXECUTION-FAULT-SCOPE.md) for what has been
hardware-checked around fault and resume and what is outside that claim.

### Reuse the overlay or start an independent job?

`reset_for_reuse()` restores guest memory to its base and rebuilds the stack.
It does **not** restore the guest's SIMD rounding mode. In a worker pool,
choose the lifetime explicitly: reuse the executor to continue with its guest
state, or construct a new one from the same process for an independent job.
Reapply the required budget and execution policies to the new executor.
Restoring only MXCSR is not a full CPU reset.

The callee below converts `1.75f32` to an integer using the guest's rounding
control. With truncation it returns 1; a newly constructed executor starts in
round-to-nearest and returns 2. The host floating-point state is not changed.

```rust
# fn check(x86: bool) -> Result<(), Box<dyn std::error::Error>> {
use rdex::{Abi, FunctionExecutor, ProcessArchitecture, ReturnKind};
# let (image, entry) = rdex_downstream_smoke::rounding_example_image(x86);
// This guest returns a C int. Use the call result appropriate to its ABI.
let convert = |exec: &mut FunctionExecutor<'_>| -> Result<i32, Box<dyn std::error::Error>> {
    Ok(match exec.vm_context.architecture() {
        ProcessArchitecture::X86 => exec.execute_win32_function_with_outcome(
            entry, Abi::Cdecl32, vec![], ReturnKind::InRegister,
        )?.require_return()?.eax as i32,
        ProcessArchitecture::X64 => exec.execute_win64_function_with_registers(
            entry, vec![], ReturnKind::InRegister,
        )?.require_return()?.rax as i32,
        ProcessArchitecture::Arm64 => return Err("unsupported guest".into()),
    })
};
let mut worker = FunctionExecutor::new(&image)?;
# worker.enable_tracing(false);
// Model a previous job that selected round-toward-zero (MXCSR bits 13:14).
worker.vm_context.engine.cpu.mxcsr |= 3 << 13;
worker.reset_for_reuse()?;
assert_eq!(convert(&mut worker)?, 1);

let mut fresh = FunctionExecutor::new(&image)?;
# fresh.enable_tracing(false);
fresh.set_require_masked_simd(true);
assert_eq!(convert(&mut fresh)?, 2);
# Ok(())
# }
# check(true)?;
# check(false)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Run one function and see what it did

`rdex::emulate` (feature `emulate`) runs a function you do not trust on inputs you
choose: a string decryptor, an API hash, an unpacker. It lays the arguments, runs
under limits, and returns the registers, every buffer, the API calls and the bytes
the run wrote, freed memory included.

```rust
# #[cfg(feature = "emulate")]
# fn example() -> Result<(), rdex::facts::ProbeRefusal> {
use rdex::facts::{Arg, Call, EmulateOptions, EmulationEnvironment, ProbeAbi, ProbeEnding};
# let (image, _, function) = rdex_downstream_smoke::example_image(false);
// `image` is a PeProcess here; a MinidumpLoader and its module's PeImage work too.
let options = EmulateOptions::new(); // optionally `.with_cancel(probe)`
let mut env = EmulationEnvironment::new(&image, image.image(), &options)?;
let run = env.call(&Call::new(function, ProbeAbi::Win64).arg(Arg::out(3)), &options)?;
assert_eq!(run.ending, ProbeEnding::Returned);
assert_eq!(run.buffers[0], [7, 8, 9]);
# Ok(())
# }
# #[cfg(feature = "emulate")]
# example().unwrap();
```

For an environment-wide ceiling, build an `rdex::facts::Budget` and pass
`EmulateOptions::new().with_budget(budget)` to `EmulationEnvironment::new`.
Match exhaustion resources with `rdex::facts::BudgetResource`.
The constructor installs it after creating the executor but before installing
Windows. The host-byte ceiling covers the installed payload and all live
copy-on-write snapshots of this environment. Restoring a saved state does not
reset cumulative instruction, API call or run-time usage; time spent building
the environment is not charged to the engine's wall-time budget.

This policy is not `Call::limits`, whose bounds and endings still apply to
individual calls. If the engine exhausts its budget during execution, the
report's `ProbeEnding::BudgetExhausted { at, resource, limit, spent, .. }`
is not a return (`result` and `sp_delta` are `None`). A budget refusal while
building the environment is `ProbeRefusal::EnvironmentNotReady` with an
`EnvironmentCause::BudgetExhausted` cause. A budget refusal while preparing a
call (frame, buffer, state write or TLS, for example) is
`Err(ProbeRefusal::BudgetExhausted { operation, resource, limit, spent, .. })`
and the call has not executed a guest instruction. Neither refusal yields a
run report.

- **Look at `ending` first.** `written`, `buffers` and `calls` are filled for every
  ending; `result` and `sp_delta` only for `Returned`. A decryptor that then calls an
  API rdex does not model ends `StoppedAtUnmodelledImport` with its text in `written`.
- **`written` is memory as it was at the end**, or at the free (`freed`). `rewritten`
  says that some of the range was written more than once, so an earlier text may be gone.
- **Nothing reaches the host:** no file, registry, network or process. The door has no
  option to read DLLs from disk and does not read `_NT_SYMBOL_PATH`. A `process` that
  you set up to look for files still does.
- **Pass every pointer argument** as `Arg::buffer` or `Arg::out`. One you leave out faults.
- **`executed` says which instructions ran.** `env.origin` finds the instruction that wrote a
  byte or a register, and `env.trace` lists what chosen instructions read and changed.
- **Each call starts from the state the environment was built with**, and the same call
  gives the same answer, unless it names a saved state. `env.save()` keeps what the last
  run left (`None` after an ending that leaves no usable state; its documentation lists them);
  `Call::after(state)` calls a function in that state, and `Call::resume(state)` goes on
  with the run that left it, for example after its step limit. `env.forget(state)` drops it.
- **Stopping early.** `Call::until(va)` stops before the instruction at `va`
  (`ProbeEnding::ReachedAddress`). After `ProbeEnding::StoppedAtUnmodelledImport`,
  `call.resume(state).answer(value, arguments)` goes on as if that function had returned
  `value`.
- **A whole program.** `Call::world(World::default())` gives the run a simulated machine:
  files and a registry in memory, processes and threads it starts, network and web
  servers you give (`World::with_server`), services, windows and messages, a keyboard on
  which nobody types, the clipboard (`World::with_clipboard`) and input hooks. Libraries
  given with `World::with_library` run their own code, their start function first; Windows'
  own `ntdll.dll`, `kernel32.dll` and `KernelBase.dll` given with
  `World::with_system_library` are found in memory, and rdex answers their functions.
  Call the program's entry point with no arguments; its exit is
  `ProbeEnding::Exited { code }`, and `Emulated` lists what it printed and which files,
  registry keys, processes, connections and libraries it touched. Nothing is read from or
  written to the host.
- **Unpacking.** `Call::until_written_code()` stops before the first instruction the run
  wrote (`ProbeEnding::WrittenCode { at }`); save the state, then
  `env.program_file(state, at, &options)` gives the unpacked program as a PE file with its
  imports (`ProgramFile`). If `at` is only the next layer, resume with
  `until_written_code()` again.
- The environment is not `Send`: one per thread. A run may hold about three times the
  memory the guest touched.

## Start a fresh call from a process snapshot

For an already loaded `ProcessSnapshot`, bind the source before constructing
the executor: `let source = snapshot.call_source(thread_id, world, origins)?;`
then `let mut exec = FunctionExecutor::new(&source)?;`. Keep `source` alive
for the executor. Select `TebWidth::Bits32` for `execute_win32_function`
(with the actual 32-bit ABI) or `Bits64` for the Win64 `execute_function`.
Each new executor gets its own stack and copy-on-write memory; this does not
resume a saved context or import handles or dynamic unwind tables.

Use `OriginSet::CURRENT` when the result must depend on captured bytes only.
Choosing `IMAGE_STATIC` permits restored or file-derived image bytes; it does
not relax the requirement for a directly captured TEB self-pointer. Leave
zero-fill disabled if a missing input should fail the call. Module lookup is
limited to classified, addressable modules of the selected world; use a
recorded path to disambiguate duplicate leaf names. The memory itself is the
world's address space, not a whitelist of modules. Folder and reconstructed
image permissions are effective emulation rights, not proof of historical
OS page protections. See the [standalone two-world call test](../examples/rdex-downstream/tests/snapshot_call.rs)
for executable success and refusal cases. The [Windows x86/x64 consumer receipt](evidence/selected-thread-bccd999c/README.md) shows how to reproduce both host builds from the same source.

## Diagnostics and acceptance

When using `rdex::pe_seeds::cxx_seeds` to find parts of Windows C++ exception
handlers, treat the returned list as **best effort**. An empty list of degraded
diagnostics is not a general completeness proof. If a handler remains both
unnamed and unclassified, `PE0032` (Degraded) reports how many handlers and
functions have uncertain coverage; it does not mean all of them use C++. When completeness matters, supply
a name resolver backed by a PDB that matches the image. Without a matching
reference, report coverage as unknown rather than treating unlisted handlers
as absent. This limitation concerns metadata discovery, not CPU execution.

Start with captured memory as-is. A missing page is not evidence of zeros.
Windows services and the zero-fill policy are opt-in; see the
[detailed handoff](VECTRE-HANDOFF.md) before enabling them. Set the desired
resource ceilings before installing Windows services if setup must be metered.
A host-byte refusal during installation is a typed engine error, not evidence
of an occupied address. Installation is not atomic: earlier mappings can
remain. After a partial installation, high-level calls, heap helpers and
import binding refuse with `rdex::IncompleteEnvironmentInstall` rather than
executing or using the unfinished services. Raising the limit alone does not
finish setup: retry installation on the same executor, or discard it.
The public raw environment field can retain the staged object for retry;
its presence is not proof of readiness. A fresh executor that never requested
services still supports ordinary calls without them. Configure the
resource ceilings with `FunctionExecutor::set_budget`; defaults are not a
worker isolation policy. Inspect typed causes rather than error text:

| Outcome | What the caller can establish |
|---|---|
| `EmulatorError::UnsupportedInstruction` | The engine refused the instruction, not a normal return. |
| `UnmappedMemory` / `PermissionDenied` on the interpreter path | Inspect address, size and access kind. With Windows dispatch, inspect the guest exception record instead if surfaced as `winapi::UnhandledException`. |
| `EmulatorError::BudgetExhausted` | Inspect resource, limit and spent; distinguish memory, service calls, guest work and time. Do not resume a worker that requires discard. |
| `MaskedSimdRunError::Unmasked` | The checked call refused the guest profile; inspect RIP and MXCSR. |
| Ordinary output validation failure | A successful call need not have a readable aggregate of the size requested. Do not reuse stale output. |

**Retrying a scalar memory access through the direct engine API.** The
`address` in a data-read or data-write error is the failing **data byte**, not
the instruction to retry. The instruction to retry is at RIP: a refused data
access leaves RIP on its instruction, as the processor does. Supply the missing
data or correct the page's permissions, then resume from RIP.

Before 2026-12-03 RIP was left *after* the instruction, and resuming from it
skipped the access. Code that saved the `on_code` address and restarts there
keeps working. Code that subtracted an instruction length from RIP must stop.

A refused access has changed no register, flag or memory byte. That is checked
for every encoding the engine executes (`isa_surface.rs`) and against the host
for a roster of scalar forms (`differential/veh.rs`). Two kinds of instruction
commit in steps and restart from what they have done: a partially completed REP
keeps its updated count and pointers, and a gather keeps its updated mask. In
32-bit code PUSHA and a direct far CALL may have stored some of their words
below ESP, which has not moved; a restart stores them again. The guarantee does
not cover the side effects of external hooks.

Run from the checkout root after provisioning dependencies. The quickstart
executes the Rust example above on two in-memory guest images, in both profiles:

```powershell
cargo +stable test --locked --offline --manifest-path examples/rdex-downstream/Cargo.toml --doc
if ($LASTEXITCODE) { throw "minimal quickstart failed" }
cargo +stable test --locked --offline --manifest-path examples/rdex-downstream/Cargo.toml --features rdex-defaults --doc
if ($LASTEXITCODE) { throw "default quickstart failed" }
```

To check binary16 conversion from a standalone Rust consumer, run:

```powershell
cargo +stable test --locked --offline --release --manifest-path examples/remu64-downstream/Cargo.toml --test f16c
```

This uses only the public `remu64` API. The cases exercise both guest modes:
feature discovery, widening, rounding on narrowing, and a checked refusal
without a destination write. They check guest state, not host F16C support
or throughput. Use `emu_start_checked_mxcsr` if unmasked SIMD exceptions
must be reported as unsupported rather than using masked execution semantics.

For handoff, run the **paired** acceptance pack from a clean tracked tree:

```powershell
$rev = git rev-parse HEAD
if ($LASTEXITCODE) { throw "cannot identify revision" }
$d = Join-Path 'target/verification/embedding' $rev
New-Item -ItemType Directory -Force -Path $d | Out-Null
foreach ($profile in 'minimal','default') {
    python -B rdex/tests/embedding_pack/run.py --features $profile > "$d/$profile.json"
    if ($LASTEXITCODE) { throw "embedding pack failed: $profile" }
}
python -B rdex/tests/embedding_pack/pair.py --commit $rev "$d/minimal.json" "$d/default.json" > "$d/pair.json"
if ($LASTEXITCODE) { throw "receipts not accepted together" }
```

Keep both original receipts and the pair report. They identify sources, fixture
bytes, Cargo features and executed processes. The checker is not a signature.
The `pe_import_model` consumer test runs an authored 2 KiB Win64 PE before
and after an unmodelled import. The pair verifier requires the fixture bytes,
a successful modelled return, a typed named refusal at its bound slot, the
original file slot restored on reset, and a successful return after rebinding.
This tests import handling, not arbitrary DLL initialization or application rollback.
Schema 18 builds the acceptance pack in a checkout-specific subdirectory of
Cargo's configured target directory. Both dependencies and executables reuse
that directory on later runs from the same checkout; different checkouts do
not share it. This avoids accepting a same-named client binary built from
another copy. No cache is deleted. Old receipts do not establish isolation.

Schema 17 retained the selected-thread check from schema 16 and requires the ordinary client in each profile to run the selected-thread
snapshot call test. Its receipt pins the generated fixture bytes and records both Win32 thread results, the Win64
result, the exact captured-only read refusal and the wrong-world refusal.
Older reports cannot establish this path and must be regenerated, not relabelled.
Both profiles must also execute the external Rust client's exhaustive construction
and matching of `UnknownLayout` and `Frame`, the plain-hook one-shot report test,
and the detailed-versus-legacy dispatch test. The checker reads the named test
results, not just the total. Accept a pair only for the intended commit.
The public API comparison uses the repository's semver baseline; an additive
method needs no baseline move. Production readiness separately requires a
passing `cargo xtask gate` and current performance evidence on the candidate.
Neither this quickstart nor the acceptance pack runs VectRE or measures speed.

### Untimed compiler-produced Win64 integer leaf

Use the trusted scalar MSVC DLL and its `fixture_sha256.fixture` from the verified
embedding pair. The command reads the DLL as data; it never loads it as a host
library. This contract covers exactly the eight-byte `probe_mix` body. A
different compiler lowering is not silently accepted as the same workload.

```powershell
# PowerShell 7.4+ preserves native stdout bytes for this redirect.
cargo +stable run --locked --offline -p rdex --example compiled_mix_replay -- $dll $fixtureSha > mix.json
if ($LASTEXITCODE) { throw "discard incomplete reference" }
$refSha = (Get-FileHash mix.json -Algorithm SHA256).Hash.ToLowerInvariant()
python -B remu64/tests/peer_receipt/compiled_mix.py mix.json --reference-sha256 $refSha --fixture-sha256 $fixtureSha
if ($LASTEXITCODE) { throw "invalid reference" }
```

On five rotate/XOR inputs, a zero-instruction stop captures the real Win64
entry frame. Separate fresh executors run the normal call and a raw four-
instruction replay. The file records all 16 GPRs, RIP, RFLAGS and the complete
entry bytes and permissions of the two pages this leaf uses; both paths verify
that neither page changed. This is a projection of the function's code and
stack, not a clone of the process. XOR's undefined final AF is recorded but
excluded from equality. The until address (a Win64 return sentinel) is a
64-bit integer: do not parse the JSON with a binary64-only number type.

The core kit also tests pausing inside this leaf without the DLL or Unicorn.
From the extracted `host/` directory, run:

```text
cargo +stable --config ../engine-kit/.cargo/config.toml test --locked --offline --release --test compiled_mix_slices
```

The guest is Win64 on either Windows host width. For each of 581 argument
pairs the test starts from the same two page images, then either runs to the
return address or stops after instruction 1, 2 or 3 and continues from the
reported RIP. It checks the register state, defined flags and cumulative
instruction count at the stop, and both complete page images at return. This
is an arithmetic and resume check, not a fresh compiler or peer measurement.

On an approved host, pass `--collect --core-sha256 $approvedCoreSha` to the
Python command and redirect its stdout to `mix-peer.json`. Accept only exit
zero. The core pin comes from outside the receipt. Verify that acquisition
offline with the same trusted reference and fixture pins using
`--peer mix-peer.json --core-sha256 $approvedCoreSha`. The collector checks
four instruction addresses/sizes, register state, mappings and page bytes.
A missing peer or an unequal result is **not** a comparison win. No timing is
performed or admitted by these checks.

**Observed result (Windows x64).** On Remu64 `2dd9c762`, both the
Win64 call and its four-instruction raw replay matched the five expected
rotate/XOR outputs. The pinned Unicorn 2.1.4 core matched all five calls
under the contract above. Flipping one final RAX bit was rejected; the
undefined AF bit is not part of the verdict. No timing comparison was made.

The [Remu64 reference](evidence/unicorn-2.1.4-win64/mix-reference.json)
and [Unicorn observation](evidence/unicorn-2.1.4-win64/mix-peer.json)
can be rechecked offline without loading either the DLL or Unicorn:

```powershell
$e = 'docs/evidence/unicorn-2.1.4-win64'
$ref = 'ea162aa6209d4ebe7711aec5413705f4dbe7dc6ab492eb699c68d7eae5b28343'
$dll = '28fa7f8cd5fcd05a0942073351cdb72cb750046d630423a6f13dc900869329f7'
$core = '010d85dce84b8f6ffaec3d5420f1b5f7768f859eb831be574c7da23e656ee8f1'
python -B remu64/tests/peer_receipt/compiled_mix.py "$e/mix-reference.json" --reference-sha256 $ref --fixture-sha256 $dll --core-sha256 $core --peer "$e/mix-peer.json"
```

### Replaying long-mode REP with 32-bit addresses

Use `engine.with_rep_entry_writeback(RepEntryWriteback::AfterFirstElement)`
when the source machine preserves the upper register halves before the first
completed element. The default (`Eager`) retains the historical Remu64
behavior. This is an explicit engine configuration: choose it from the source
machine, not the replay host. Clones retain it; when restoring registers into
a new engine, supply the same policy separately. Neither choice changes which
bytes a completed iteration addresses, or the address width in other modes.

### Flags on a repeated comparison read error

For REPE/REPNE CMPS and SCAS, the default restores instruction-entry flags
when a guest operand read returns `UnmappedMemory` or `PermissionDenied`.
This follows the [Intel SDM, Vol. 2, REP prefixes](https://cdrdv2-public.intel.com/835757/325383-sdm-vol-2abcd.pdf).
A Windows x64 capture on an AMD processor instead showed arithmetic flags
`0x44` after four equal byte comparisons in REPE SCASB; the incoming bits
were `0x891`. That observation is not a rule for every AMD processor or form.

To replay a source known to keep the completed comparison, configure the
engine with `engine.with_rep_read_fault_flags(RepReadFaultFlags::LastComparison)`.
Record this choice with the source snapshot; CPU registers alone do not
encode it. Both policies keep the same count, next operand addresses, fault
and restart IP. Before the first completed comparison both leave entry
flags. A successful comparison, a cooperative stop and a work quota retain
their existing, distinct semantics. This setting does not select the addr32
register policy above.
