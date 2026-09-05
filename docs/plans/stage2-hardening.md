# Stage 2 hardening — give the new axis an oracle, and automate the gate

> **STATUS: COMPLETE — history, not backlog (banner added 2026-09-05).** All four tasks shipped
> and each has an artefact in the tree, checked rather than assumed: H1 is `cargo xtask gate`
> plus the crate-wide `unsafe` policy; H2 is `rdex/tests/win64_abi_oracle.rs`; H3 is
> `cargo xtask mutants` with `remu64/tests/mutants.recorded`; H4 is the proptest in
> `remu64/tests/memory_model_test.rs`. **The live queue is `docs/plans/production.md`.**

Stage 2 shipped ~14.5k lines on an axis the differential oracle does not cover. The oracle
validates **instruction semantics** against the host CPU; Stage 2's machinery — fault routing,
hooks, the CoW memory model, the Win64 ABI, the emulated WinAPI — is verified only by
hand-written tests. Building it produced direct evidence that hand-written tests on this axis
have shared blind spots:

- **three vacuous MXCSR assertions**, all the same shape: a fixture constant equal to
  `CpuState::default()`, so a fresh engine satisfied the assertion whether or not the code
  under test did anything;
- a **stack-argument test that wrote to the call-site slot instead of the callee-entry slot**
  and passed because fresh stack reads zero and it never asserted the write-back — an
  implementation using `0x20` or `0x30` would have passed it identically;
- **two gate tests that passed against the pre-fix code** they were written to catch;
- **four `Stop` arms with no test at all**, where a copy-paste slip would silently turn a
  requested clean halt back into an error.

`CLAUDE.md` already records this failure mode for the ISA ("the hand-written suite has
shared-blind-spot bugs by construction"). It has now reproduced on the new axis. The answer is
not more hand-written tests — it is the same answer the ISA got: an oracle, plus a gate that
runs without anyone remembering to run it.

Baseline to hold throughout: **106 test binaries, 1119 tests, 0 failures** under
`REMU64_REQUIRE_AVX=1 cargo test --workspace`, with `cargo fmt --all --check` and
`cargo clippy --workspace --all-targets -- -D warnings` clean.

## Global Constraints

Same as the previous stages, and they bind every task here.

1. Rust edition 2024, toolchain pinned 1.98.0. Do not bump it. No new **runtime** dependencies;
   dev-dependencies need a justification in the report.
2. Gate: `cargo fmt --all`, then `cargo clippy --workspace --all-targets -- -D warnings` clean,
   then the crate's tests. Paste real output tails into the report. A gate you did not run is
   a gate that failed.
3. Follow the Intel SDM / the documented platform behaviour; state deliberate divergence in a
   `///` comment with the reason.
4. The whole workspace must keep compiling, including `examples/`.
5. No panicking accessor on a path taking a register or address from decoded/guest input.
6. **Do not run any git command that mutates history or the index** — no `add`, `commit`,
   `checkout`, `stash`. Leave work in the working tree; the controller commits. If you need a
   baseline measurement, count `#[test]` attributes or use a second checkout.
7. Do not dispatch subagents.
8. Do not touch files outside your task's declared list.
9. No CPUID feature bit.
10. Backwards compatibility of defaults.

---

## Task H1 — a gate that runs itself, and a guard on `unsafe`

**Files:** new `xtask/` crate (or a `scripts/` entry point — decide and justify), root
`Cargo.toml`, `remu64/src/lib.rs`, `rdex/src/lib.rs`, `remu64-tui/src/main.rs` or its `lib.rs`,
`.githooks/` plus whatever wires it up, `CLAUDE.md`.

**Problem.** There is no CI, no git hook, and no `xtask` — `ls -d .github xtask .cargo` returns
nothing and `.git/hooks` holds only samples. Every green result this project has rests on
someone remembering to run three commands. A session that forgets lands a regression silently.

GitHub Actions is the wrong tool here and should not be added: the differential oracle only
runs on an x86-64 host **with AVX**, and `REMU64_REQUIRE_AVX=1` is what turns a silent skip
into a failure. A cloud runner would either skip the project's most valuable tests or need
specific hardware. The gate belongs on the machine that can actually run it.

**Requirements.**

1. One entry point that runs the full gate: `cargo fmt --all --check`, then
   `cargo clippy --workspace --all-targets -- -D warnings`, then
   `REMU64_REQUIRE_AVX=1 cargo test --workspace`. It must fail loudly on the first failing
   step, print which step failed, and exit non-zero. Prefer `xtask` over a shell script —
   it is cross-shell, it is Rust, and it can be tested; if you choose otherwise, justify it.
2. A `pre-push` hook that runs it, wired through `core.hooksPath` so it lives in the repo and
   is version-controlled rather than in `.git/hooks`. Include the one-line command a fresh
   clone needs to enable it, and put that line in `CLAUDE.md`.
3. The hook must be **bypassable on purpose** (`--no-verify` already does this) but must not be
   silently skippable — if the AVX oracle would skip, the gate fails, because a skipped oracle
   is the failure mode `REMU64_REQUIRE_AVX=1` exists to prevent.
4. `#![forbid(unsafe_code)]` on `remu64` — grep confirms it currently contains **zero** `unsafe`,
   so this is free today and expensive to add later. `rdex` has exactly one `unsafe` block
   (`minidump_memory.rs`, the mmap keepalive): put `#![deny(unsafe_code)]` on the crate and an
   explicit, commented `#[allow(unsafe_code)]` on that one item, so the next one has to argue
   for itself. Check `remu64-tui` and `remu64-protocol` too.

**Gate.** The entry point runs green on the current tree and non-zero when you deliberately
break one step (show all three failure modes in the report); `#![forbid(unsafe_code)]` compiles;
adding a token `unsafe {}` to `remu64` fails the build (verify, then revert).

---

## Task H2 — a differential oracle for the Win64 ABI

**Files:** new `rdex/tests/abi_oracle/` (or a single new test file — decide),
`rdex/Cargo.toml` if a dev-dependency is needed.
**Do not modify `rdex/src/**`** unless the oracle is impossible without it; if it is, say what
you need and why.

**Problem.** The Win64 calling convention had four independent bugs, and the tests written to
prove the fix included one that wrote its argument to the wrong stack slot and passed anyway,
plus two that passed against the pre-fix code. Correctness there currently depends on whoever
wrote the test having computed the same offset the implementation computes — which is exactly
the shared blind spot the differential oracle exists to remove for instructions.

**The same trick works one level up.** The host is an x86-64 Windows machine with a real
Microsoft-ABI compiler in the toolchain (`rustc` itself emits `extern "win64"` functions). So:
take a function, run it **natively** on the host, run it **under the emulator**, and compare.
The host is the source of truth, exactly as it is for instructions.

**Requirements.**

1. Define the callee in Rust as `extern "win64" fn`, so `rustc` — not the test author —
   decides where the arguments go. Get its machine code at runtime (its function pointer plus
   a length you can establish; if reading your own `.text` proves fragile, assembling with
   `iced_x86`'s encoder from a single shared description is an acceptable fallback, but say why
   you fell back).
2. Call it two ways and compare: natively through the function pointer, and under
   `FunctionExecutor` with the same arguments marshalled through `setup_fastcall`. Assert the
   return value matches, and where the signature allows it, that observable side effects on a
   caller-supplied buffer match byte-for-byte.
3. Cover the signature shapes that actually broke: 6 and 7 integer arguments (odd and even
   stack-argument counts), `(double, double)`, the mixed `(int, double, int, double)`
   positional case, a `double` in a **stack** slot, and a by-reference struct argument.
4. **The oracle must be able to fail.** Before you finish, deliberately break one thing in
   `setup_fastcall` (a wrong stack offset, or a float routed to an integer register), confirm
   the oracle catches it, and restore. Report what you broke and what the failure looked like.
   A new oracle that has never been seen to fail is not yet evidence of anything.
5. Skip cleanly and loudly on a non-Windows or non-x86-64 host, following the pattern
   `remu64/tests/differential/avx.rs` already uses for `REMU64_REQUIRE_AVX` — a skip must be
   turnable into a hard failure by an environment variable.

**Gate.** The oracle passes on this host; it fails when `setup_fastcall` is broken (shown);
`cargo test -p rdex` stays green overall.

---

## Task H3 — measure how much of the suite proves nothing

**Files:** report only, plus whatever test fixes the results justify (declare them in the
report before changing them).

**Problem.** Three vacuous assertions were found by hand this stage, each by accident. Nobody
knows how many more there are. `cargo-mutants` answers that mechanically and runs on stable.

**Requirements.**

1. Install `cargo-mutants` (a dev tool, not a dependency — it does not enter `Cargo.toml`).
2. Run it **scoped**, not over the whole workspace: 44k lines would take many hours. Target the
   Stage 2 surface, where the risk is concentrated and the oracle does not reach —
   `remu64/src/memory.rs`, `remu64/src/hooks.rs`, the hook and fault paths in
   `remu64/src/engine.rs`, and `rdex/src/{zero_fill,thread_context,minidump_memory,fastcall}.rs`.
   Use `--file` / `--exclude` and say exactly what you ran.
3. Report every **surviving mutant** — a change to the source that no test noticed. For each,
   say whether it is a real coverage hole or an equivalent mutant (a change with no observable
   behaviour). Do not fix anything before reporting; a list of survivors is the deliverable,
   and its size is the answer to "how much of this suite proves nothing".
4. Then fix the survivors that are real holes, cheapest first, and re-run to show them killed.
   If the list is long, fix what you can and rank the rest.

**Gate.** The report names the exact command, the mutant count, the survivor list with a verdict
per survivor, and a re-run showing the ones you fixed are now killed.

---

## Task H4 — property-test the memory model

**Files:** new `remu64/tests/memory_model_test.rs`, `remu64/Cargo.toml` (dev-dependency).

**Problem.** `CowMemory` plus permissions plus fault routing plus retry-once is a state machine
with enough interacting rules that example-based tests will not cover it — and two genuine bugs
in it (the mapped-but-unreadable conflation, and the overlay read bypass) were found by reading,
not by testing. `1F` deferred `cargo-fuzz` for needing nightly; `proptest` does not.

**Requirements.**

1. Add `proptest` as a **dev-dependency** of `remu64` only.
2. Write a reference model — a plain `BTreeMap<u64, (u8, Permission)>` over a small address
   space is enough — and generate random sequences of `map` / `unmap` / `protect` / `read` /
   `write` against both it and a real `CowMemory` over an `OwnedMemory` base, asserting the
   results agree: same value on success, and **the same error kind, address and size** on
   failure. The address/size convention is the part most likely to drift, so assert it.
3. Keep the address space small (a handful of pages) and the operation count modest, so
   failures shrink to something readable and the test stays fast enough for the pre-push gate.
4. **Show it can fail:** reintroduce one of the two known-and-fixed bugs (the readability probe
   standing in for a presence check is the easy one), confirm the property test finds it,
   report the shrunk counterexample, and restore.

**Gate.** The property test passes, runs in a few seconds, and has been shown to catch a
reintroduced real bug.
