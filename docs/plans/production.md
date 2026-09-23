# The road to production

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:executing-plans` (inline) or
> `superpowers:subagent-driven-development`. Steps use `- [ ]` for tracking.

**Goal:** both crates fully working and honestly documented, for both architectures, from both
input formats.

**This file is the ordering and the completion criteria, not a third copy of the work.** What each green command is allowed to claim is in [`docs/CLAIMS.md`](../CLAIMS.md); honesty/docs leftovers are in [`hardening.md`](hardening.md). The
detail lives in `docs/ROADMAP.md` (ISA and performance) and `docs/plans/dual-architecture.md`
(32-bit, PE, the devirtualization workbench). Where an item exists there, this file points at
it rather than restating it. Where an item existed in neither, it is written out here.

## What "production" means here, per component

Say it plainly, because the two crates are different products with different bars.

| component | done when |
| --- | --- |
| **`remu64`** — the emulator | every instruction a modern compiler emits dispatches, and each is proven against the host CPU; both `Mode64` and `Mode32` hardware-gated; no CPUID bit advertises what does not dispatch; public API documented under `#![warn(missing_docs)]` |
| **`rdex`** — the analysis tool | loads **both** minidumps and PE images, for **both** widths; calls a function correctly under all five calling conventions; the emulated Windows layer answers with the right TEB layout for the width |
| **`remu64-tui`** | breakpoints, editable state, a memory panel; no busy-poll |
| **the gate** | `cargo xtask gate` green behind the `pre-push` hook, with a strict-mode variable and a `preflight` term for **every** oracle, so a green run cannot mean a skipped one |

## Build targets — settled, and verified

`i686-pc-windows-msvc` is **installed for the stable toolchain `rust-toolchain.toml` selects**,
and the arrangement was verified end to end before this plan relied on it. **Re-verified
2026-09-05**: `rustup target list --installed` inside the repo answers `i686-pc-windows-msvc` and
`x86_64-pc-windows-msvc`, and `rustc --target i686-pc-windows-msvc` produces a linked executable
whose PE machine field is `0x14c`, containing a real `extern "stdcall"` callee, which runs and
prints its answer. (This section said "pinned 1.98.0" until `89b6a09` moved the file to
`stable`.)

**The caveat, because it is probably how the opposite belief arose and is recorded here so it
does not arise again:** that is true under the toolchain the repository selects. The same build
run from a directory outside the repo uses the *default* toolchain, which does not have the
target, and fails with "the `i686-pc-windows-msvc` target may not be installed". The honest
statement is "installed for the toolchain the repo selects", never "installed globally".
So:

- **32-bit fixtures are built as 32-bit.** The Stage 6.7 ABI oracle cross-compiles its callees
  to `i686-pc-windows-msvc`, lifts their bytes out of that PE **with Stage 5's own loader**, and
  runs them natively through Stage 4A's compatibility-mode excursion. No child process, no IPC,
  no second copy of the stub JIT — and it joins the two halves of this plan instead of adding a
  third mechanism.
- **64-bit stays 64-bit.** The workspace's own build, the differential oracle and the Win64 ABI
  oracle are unchanged.
- `xtask` grows the cross-build step, so a stale or absent fixture fails the gate rather than
  silently skipping the oracle — the rule every oracle here already follows.

---

# The order, and why it is this order

## Phase 1 — finish the ISA (blocks "runs real code")

Nothing downstream is worth building on an engine that stops on a common instruction. Each item
is gated by the differential oracle; that is what makes "implemented" mean anything here.

- [x] **P1.1 The VEX gaps — done. 130 of 164 encodings were missing, not 56; 113 now dispatch, 17 remain and are named.** Recorded in `remu64/tests/differential/avx.rs`'s own
  "not covered" section, where the next reader sees them: the whole VEX conversion family,
  `VMOVMSKPS`/`VMOVMSKPD`, `VCMPSS`/`VCMPSD`, `VMOVHLPS`/`VMOVLHPS` and the VEX half-moves,
  `VBLENDPS`/`VBLENDVPS`, `VROUNDPS`, `VPTEST`, `VDPPS`, `VLDDQU`, the `VMOVNT*` stores,
  `VEXTRACTPS`/`VINSERTPS`, `VBROADCASTF128`, `VZEROALL`, and the SSE3 float VEX forms.
  **Highest priority in the whole plan:** a modern compiler emits VEX encodings of everything,
  so these are hit before the legacy forms are.
- [x] **P1.2 the stragglers — done.** `FCMOVcc`, `FXRSTOR64`, `PREFETCH`. See
  `docs/ROADMAP.md`.
- [x] **P1.3 x87 — done, and the roadmap's whole 1B list was already implemented**, which a probe by
  execution established and no reading would have. What was actually missing was different and
  worse: `WAIT`/`FWAIT` had no dispatch arm, so every `FN`-form instruction halted on its own
  first byte; and `FXRSTOR` silently dropped the entire x87 state. Both closed, along with the
  eight transcendentals' gating and eight real disagreements with silicon. The 33 that remained
  are **now zero** — `grep -cE "^CODE64 F.* NoArm" remu64/tests/isa_surface.expected` answers 0,
  which is the form this entry should have carried from the start.
  Closed in two waves. The first took `FISTTP`, the `FI*` integer family and
  `FTST`/`FXAM`/`FXTRACT`, and closed a live CPUID violation with them: **`CPUID.(01H):ECX`
  bit 0 was set, SSE3 promises `FISTTP`, and none of its three widths had an arm.**
  `cpuid_honesty_test.rs` could not see it because its SSE3 row is a hand-written list of ten
  "defining members" — a list standing in for a rule about a family, the sixth time that shape has
  been found here and the first time it was hiding something live.
  The second took `FLDENV`, `FNSAVE`/`FRSTOR`, `FBLD`/`FBSTP` and the five 287-era leftovers.
  **The leftovers were decided by execution rather than by guessing what a no-op should do**:
  `FNENI`/`FNDISI`/`FNSETPM` measured as exact no-ops that do not move the FPU instruction
  pointer, `FFREEP` as free-then-pop, `FSTPNCE` as `FSTP`.
  **Two pre-existing bugs fell out.** `f80_to_f64` returned a bare `f64::NAN` for every NaN,
  discarding sign and payload — found on the oracle's *first draw* of the `FNSAVE`/`FRSTOR` round
  trip, and shared with `FLD m80fp` and `FXRSTOR`. And `FIST`'s overflow check asked whether
  truncation changed the value rather than whether the result fit, so the destination's legitimate
  minimum was reported as an overflow: silicon leaves `PE` only for `-32768.5`, remu64 set `IE`.
  **That one is the sharpest lesson in this entry**: no oracle case read the status word after an
  integer store, and the new roster alone was *still* green at 20,000 iterations, because random
  draws never land on a boundary of measure zero. A fuzzer covers the space; a pinned case covers
  the point the space has no room for. Both are now in the tree.
  Recorded and not fixed: reserved control/status-word bits are unmasked on load, and
  `xsave_state_test.rs` currently **pins that wrong answer**, which makes the fix more urgent
  rather than less; `FDP` is unmodelled; `FBSTP`'s `IE` is modelled but not oracle-gated.
- [x] **P1.4 rounding for the narrowing and int-to-float conversions — done, and the entry was
  already stale.** `RoundingMode::narrow_f64_to_f32` and `round_i64_to_f32`/`_f64` were already
  in the tree and already wired: `CVTPD2PS` and friends read MXCSR before this task started —
  P1.1's rewrite onto one shared conversion routine carried them along. What was missing was the
  **gate**, which is the part that makes it true rather than plausible. Two oracle cases now run
  the conversions under all four MXCSR modes, and both catch a hardcoded
  `RoundingMode::Nearest`. Green at `REMU64_DIFF_ITERS=100000` — the count matters here, because
  wave 3C.1's one-ulp square-root bug surfaced only at iteration 3869.
- [x] **P1.5 the closing measurement — done, and Phase 1's goal is *not* met.** A probe built
  from `iced_x86`'s own tables — every `Code` variant, built generically from its `OpCodeInfo`,
  encoded, decoded back for a round-trip check, and executed — covered the whole 64-bit
  Legacy+VEX surface: **2,536 encodings, 1,754 dispatch**. Restricted to the families remu64
  claims: **2,085 probed, 1,748 dispatch, 337 do not.** Zero panics across 2,700 executions.
  Complete with zero gaps: **SSE3, SSSE3, SSE4.1, AVX2, BMI1, BMI2, CMOV**.
  The by-name gap lists now live in `remu64/tests/differential/` beside the cases that would
  close them, replacing four stale lists — the x87 one is the first in this project ever to
  survive a re-probe unchanged.

- [x] **P1.6 EVEX no longer executes as VEX — done.** `evex::guard` is the **first statement**
  of `execute_instruction`, which has exactly one caller, so it is one funnel rather than a
  check copied into each arm. It reads what the encoding *carries* (opmask, zeroing, broadcast,
  embedded rounding, SAE, ZMM operands including a VSIB index, and a mask-register **operand**)
  against what the handler *models*, and refuses on the difference — naming the feature rather
  than the mnemonic, since `UnsupportedInstruction("Vaddps")` would be a lie about what is
  unsupported.
  **Default-deny, and verified as such:** the opt-in table is a separate match from the dispatch
  table with an empty catch-all, so a new handler gains its author the VEX form and nothing
  else. Checked by adding a `Vfmadd231ps` arm — then P1.10's next mnemonic, with no dispatch arm
  of its own yet — and confirming its masked EVEX form was still refused. P1.10 has since landed
  and given it a real one (`execute_fma`, commit `1f45081`): the same mnemonic that was checked as
  a hypothetical is now a shipped handler, and its masked EVEX form is still refused — a stronger
  result than the one originally verified, not a weaker one.
  **Measured, with the denominator reproduced to the unit:** of 1,496 encodable masked forms,
  306 previously *ran to completion with the opmask silently ignored*; **2 now do**, and those
  two are the `VPXORQ` codes that genuinely model it. Zero capability lost — the list of
  canonical encodings that run to completion is byte-identical before and after.
  **Unmasked EVEX.128/256 is deliberately allowed.** Its only architectural difference from the
  VEX form is that it zeroes 511:128 rather than 255:128, and remu64 has no ZMM register file,
  so those bits are not state this engine can hold or report. Refusing would halt a run remu64
  answers *correctly*, and this project prefers a halt to a wrong answer — not to a right one. A
  test runs both encodings side by side and asserts equality, which is where the decision fails
  if it is wrong; the source says adding a ZMM file requires re-arguing it.
  **The brief was wrong about the feature list**, and the correction is the sharpest argument
  for per-feature granularity: `vpcmpeqb k2, xmm1, xmm2` also ran silently, because under EVEX
  the same mnemonic writes a *mask register* where VEX writes a vector — and the handler
  **deliberately models that**, while ignoring a write-mask *on* it. So it opts into
  `MASK_OPERAND` and not `OPMASK`: the plain form runs, the write-masked form refuses. Neither
  a per-handler nor a per-encoding-form allowlist could express that.

### The goal, measured (2026-09-02) - `docs/research/2026-09-02-real-binary-coverage.md`

"Every instruction a modern compiler emits" was a slogan. It is now a number, taken against the
x64 sample - `System32`, the Rust toolchain, and this repo's own `rdex.exe`, 59 paths of which 58
are present on this host - disassembled **function-scoped through `.pdata`** rather than by a
linear sweep, and cross-checked by *executing* each distinct encoding in the engine.

**The figures below are the tree of 2026-09-02 and every one of them has since moved. They are
kept, struck, as the starting point the progression table below measures from; the live numbers
come from `cargo xtask coverage` and the current column of that table.**

- ~~**66.8M instructions in 830,824 functions. 99.9516% reach a dispatch arm; 99.8083%
  execute.**~~ → 66,400,365 instructions in 826,553 functions; 99.9854% reach; **99.8415%**
  execute (re-run 2026-09-05).
- ~~**0.110% of functions** (910 of 830,824) contain something remu64 refuses. **15 of the 59
  binaries are at 0.000%.**~~ → **295 of 826,553 (0.0357%)**, and **24 of the 58 present
  binaries** are clean. Zero panics, zero hangs across the real encodings, then and now.
- ~~By *distinct encoding*, 78.9%~~ → **85.6275%** (1269 of 1482) - which is still the number
  that matters for finishing. The gap between the two is the long tail, and the tail's shape is
  what `cargo xtask coverage` prints rather than what this bullet used to assert.

**Rank by breadth, not by count.** Raw counts are dominated by two crypto/ML kernels; how many
binaries contain a thing is what predicts halting. The old order was wrong on three points.

**EVEX: the exposure P1.6 closed was real, and is now measurably zero.** 41 System32 files carry
EVEX, including a 47-instruction routine inside `ntdll.dll`'s own `.pdata`. Of 115,591 EVEX
instructions in the deep sample, exactly 6,444 execute - **every one of them `VPXORQ`**, the one
op remu64 models with opmask support. `SysWOW64` ships none at all.

## Phase 0 - the machinery, built before the remaining content — **COMPLETE**

All three pieces are in the tree: **M1** the `Code`-keyed expectation file, **M3**
`cargo xtask coverage`, **M2** `cargo xtask mutants`. Each of the six rules below now has a
machine behind it, and each machine has already found something no reading had: M1 found EVEX
running as VEX, M3 re-ranked this plan's own priorities three times, and M2's first reading found
three bits of the EVEX guard that no test executed.

The method that has found every real bug in this stage is six rules, and each was earned by a
specific finding rather than reasoned into existence:

1. **A list is never the authority - ask by execution.** Five lists out of five were wrong, and
   qualitatively so: "56" against a measured 130; "the whole x87 1B list is missing" when all of
   it was present and what was actually absent was `WAIT`, which killed twelve instructions and
   which no list named.
2. **The reference must sit outside the implementation** - silicon, the OS loader, a compiler.
   Never a second reading of the specification by the person who wrote the code. The SDM's own
   pseudocode for `HADD` is **observably wrong** about NaN order; careful reading was the source
   of that bug, not the defence against it.
3. **A green test is not evidence. Break it and watch it go red.** Every claim in this stage was
   verified by injection.
4. **The dangerous defect is a test that cannot fail** - not an absent test, a present and blind
   one. `MPSADBW`'s roster ran exactly the two `imm8` values on which the bug was invisible; an
   assertion of `contains("x86")` was satisfied by the message's own trailing "x86-64 only"; and
   sixteen predicate values above 15 were assembled by nothing at all.
5. **Refuse rather than guess.** EVEX ran as VEX and produced a wrong vector silently. A halt is
   honest; a wrong answer is not.
6. **Measure against reality, not against the specification's surface** - 59 shipped binaries,
   not an argument about what compilers emit.

**All six are currently applied by hand, in every wave.** That is the gap this phase closes. The
three pieces below turn the method into machinery, and they come **before** the remaining content
work because they make every later wave self-checking rather than checked by whoever is driving.

- [x] **M1 The `Code`-keyed expectation file — done.** `remu64/tests/isa_surface.{rs,expected}`,
  7,259 lines whole-file (7,090 of them `CODE` rows, one per encoding), compared **in both
  directions**, sweeping in 0.07s.
  The claimed set is **computed rather than listed**: four pure-`iced` predicates
  (`is_instruction`, mode legality, `!is_privileged` — whose flag covers ring-0 *and* IOPL, which
  is exactly P1.12's rule — and `encoding() in {Legacy, VEX, EVEX}`, which drops XOP/3DNow!/KNC
  without naming a mnemonic), plus one that makes the set **grow by itself**: a family is claimed
  when remu64's own CPUID, *executed in the engine*, sets its advertising bit. So AES, SHA, PCLMUL
  and F16C are absent today **because their bits are clear**, and P1.8 setting bit 25 makes them
  appear with no edit to the test — which is exactly what happened to FMA under P1.10 setting bit
  12: it was on this same list until the bit went live, and then it grew into the claimed set by
  itself.
  Two exceptions, argued in the file: MMX (bit deliberately clear, and P1.13 decided that is
  where it stays) and EVEX
  (keyed structurally on `encoding()`, not on fourteen `AVX512_*` names that would rot when iced
  adds a fifteenth — P1.6 made remu64's EVEX answer a *decision*, and a decision must not drift).
  The guard reason is keyed on the **feature list only**, because `VPCMPEQB` models the mask
  destination but not a write-mask on it, so one form runs and the other refuses — a bare
  `RefusedByGuard` marker could not tell them apart.
  *(Verified all three ways, each reverted: adding a `Pslldq` arm reports `NoArm -> Executes` for
  both modes; deleting `Psrldq`'s reports the reverse; renaming one word inside a guard reason
  moves 1,083 lines. Every failure opens with what to do, not with a diff.)*
  **Totals: do not read them here.** This entry used to carry "CODE64 2,064 `Executes` / 859
  `NoArm` / 668 `RefusedByGuard` / 63 `DecoderRejects`; CODE32 1,943 / 811 / 667 / 15", which was
  true when it was typed and is not now — P1.1, P1.2, P1.3, P1.8, P1.9 and P1.10 each moved rows
  from `NoArm` into `Executes` without anyone editing this line. Re-taken 2026-09-05 it is
  **CODE64 2402 / 647 / 668 / 63; CODE32 2257 / 621 / 667 / 15**, and it will be wrong again. The
  answer that stays true is the command:
  ```
  grep '^CODE64 ' remu64/tests/isa_surface.expected | awk '{print $3}' | sed 's/(.*//' \
      | sort | uniq -c
  ```

- [x] **M2 Mutation testing as a recurring gate — done, and it paid for itself on the first
  reading.** `cargo xtask mutants`, with the scope written down as data in `xtask` and the result
  compared against `remu64/tests/mutants.recorded`. Deliberately not a gate step: one mutant costs
  a rebuild plus the whole suite.
  **The record holds identities, not a count** — that is the difference between a gate and a
  diary. A run whose survivors are all named passes; one producing a survivor the record does not
  name fails, naming it. Every survivor carries a reason that must be either "a real gap, and here
  is the test that should exist" or "this mutation is unobservable, and here is why", and the
  parser refuses a survivor without one. `unviable` is kept apart from `caught` (an unviable
  mutant never compiled, so nothing was measured on it), the four categories must sum to
  `generated`, and a unit test requires every file in scope to appear exactly once — measured or
  explicitly `not-measured:` — so the file cannot imply coverage it never had.
  **First reading, `engine/evex.rs`: 28 mutants, 5 survivors, and three were real.** The `|=`
  lines carrying embedded broadcast, embedded rounding and suppress-all-exceptions were executed
  by no test in the tree with their condition true — three of `EvexFeature`'s seven bits set by
  code the suite never ran, in the default-deny guard whose whole job is refusing them. Worse than
  losing a bit: `&=` clears an already-accumulated `OPMASK`, so a *masked broadcast* would have
  been admitted. Closed by five tests; survivors **5 -> 2**, and the two that remain are argued
  unobservable (`|` -> `^` on disjoint single-bit flags is the same value).
  **Scope status, 2026-09-09: all five files measured, and the record carries no `not-measured:`
  line at all.** `evex.rs` 28 mutants / 2 survivors, `data_transfer.rs` 197 / 10, `memory.rs`
  390 / 7, `cpu.rs` 528 / 272, `packed_misc.rs` 587 / 19 in 11 h 11 m — 1730 mutants and 310
  survivors, every one of them named and argued in `remu64/tests/mutants.recorded`. The scope is
  five files, not the engine; the cost model in that file prices the sixth at 85 s per mutant.
- [x] **M3 Real-binary coverage as an `xtask` command — done.** `cargo xtask coverage`, backed by
  the `remu64-coverage` workspace member, with the 59 x64 and 43 SysWOW64 sample paths checked in
  beside it. The method is the scratchpad tool's, unchanged and now documented as a method: PE
  parsed by hand, x64 images swept **function-scoped through `.pdata`** as well as linearly, every
  distinct `Code` classified by **executing its real bytes out of the binary**. `xtask` stays
  dependency-free — `coverage` shells out to the new crate exactly as every gate step already
  shells out to cargo — and it is deliberately *not* a gate step.
  **A path in the sample that does not exist on this host is a failure, exit 2, not a skip**: a
  percentage printed under a heading naming a sample it was not taken over is the failure this
  project's whole gate exists to prevent.
  It reproduced `a7ebfff`'s published figures to the digit before anything was built on it, two
  runs differ only in the elapsed-time line, and commenting out one dispatch arm moves the number
  and names the orphaned encoding in the tail. Cross-checked against `isa_surface.expected` — of
  the 313 ranked tail rows, 222 fall in that file's claimed set and **219 agree**; the three that
  differ are EVEX codes whose *real* bytes carry an opmask where the canonical synthesised form
  does not, so both artefacts are right and P1.6's guard is visibly firing on production code.
  **Two corrections to commit messages that cannot themselves be edited, recorded here because
  this branch corrects its own record in the open rather than rewriting history:** `c8758c4`'s
  message states that 219 of the 313 rows fall in the claimed set; the claimed-set figure is 222,
  not 219 — the agreeing count above and the three named EVEX divergences are unaffected. And
  `96cc0c2`'s message states "130 FMA rows, zero of them `Executes`"; at the time this paragraph
  was written the reproducible figure was **404 rows, 202 per mode — 147 `NoArm` and 55
  `RefusedByGuard` in each — and zero `Executes`**, from:
  ```
  grep -cE "^CODE(64|32) (VEX_|EVEX_)?Vf(n?m(add|sub))" remu64/tests/isa_surface.expected
  grep -E "^CODE(64|32) (VEX_|EVEX_)?Vf(n?m(add|sub))" remu64/tests/isa_surface.expected \
      | awk '{print $1, $3}' | sort | uniq -c
  ```
  **P1.10, later in this same branch, made every number in that paragraph wrong** by setting the
  FMA CPUID bit and dispatching the family. Run today, those same two commands report **596 rows,
  298 per mode — 192 `Executes`, 51 `NoArm` and 55 `RefusedByGuard` in each** — `RefusedByGuard`
  unchanged (the EVEX-masked forms P1.6's guard already refused), `NoArm` down and `Executes` up
  by exactly the encodings P1.10 wired in. This is the argument surviving its own counter-example:
  a hand-carried count beside a generated artefact goes stale — this one did, mid-branch — but a
  count that ships with the command that regenerates it is discoverable in one line instead of
  never, which is what just happened.

## Phase 1 - the remaining work, ordered by measurement

**Where the tail stands now — re-measured with `cargo xtask coverage` after P1.7, P1.10, PCLMUL,
the x87 work, ADX/SHA and AES/VAES, so this table is the current one and not a historical note.**

| | after P1.7 | after P1.10 + PCLMUL | after x87 | after ADX + SHA | AES + VAES | now (2026-09-05) |
| --- | --- | --- | --- | --- | --- | --- |
| functions containing a halt | 685 (0.0824%) | 486 (0.0585%) | 432 (0.0520%) | 393 (0.0473%) | 331 (0.0398%) | **295 (0.0357%)** |
| binaries with none, of 58 present | 18 | 19 | 23 | 24 | 24 | **24** |
| distinct encodings executing (x64) | 80.11% | 82.20% | 83.68% | 84.35% | 85.57% | **85.6275%** (1269/1482) |
| distinct encodings executing (x86) | 81.16% | — | — | 84.59% | 85.10% | **85.2740%** (996/1168) |
| instructions executing | 99.8121% | 99.8270% | 99.8273% | — | 99.8422% | **99.8415%** |

**The x86 column is a linear sweep and X3 measured what that costs**: 99.3% of the sites in the
32-bit *tail* are data-in-code, so the encodings it counts as missing are largely encodings that
are not there. `cargo xtask coverage` now prints that discount above the tail it applies to.

**Read the "binaries with none" row against the one above it.** It did not move, and that is not a
stall: `bcryptprimitives.dll` went from 28 halting functions to **3**, which is 25 of the 62 this
wave removed, and three is not zero. What is left in it is one MMX `PSUBB mm`, one `RDRAND` and one
`RDSEED` — a binary is counted clean or not, so the last three functions cost as much as the first
twenty-five did. Rate is the honest measure here; the binary count is a threshold and thresholds
move in steps.

**The character of the tail has changed with this wave, and that is the finding.** The classic
SIMD, x87 and crypto families are done. What now stands at the top by breadth is two things
neither of which is "another family to implement": AVX-512 (ZMM forms `RefusedByGuard` by P1.6's
guard, working as designed; plus `NoArm` on the AVX-512-only *mnemonics* at 128/256 width, which
is a different question — see below), and the segment/descriptor group. Whoever picks the next
implementation wave should take that as the ordering, not the raw counts.

**A gap the previous tails hid, now visible: EVEX-only mnemonics at 128/256 width.** P1.6's policy
routes an unmasked `EVEX.128/256` through the VEX handler, which works whenever the mnemonic *has*
a VEX sibling. `VPXORD`, `VMOVDQU64`, `VMOVDQA64` and `VMOVDQU8` do not — they are AVX-512-only
names for operations remu64 already implements under other names — so those forms show `NoArm`
rather than executing, at 2-3 binaries each. Cheap to close and it claims no new CPUID bit
(dispatching more than is claimed is allowed; the honesty rule binds the other direction). Sized
and decided before it is scheduled, not assumed.

~~**`STR`, `VERR`, `VERW`, `LTR` and `LLDT` are in the 64-bit sample too**, at 4-5 binaries each —
the plan's X2 framed the descriptor question as a 32-bit one on the strength of the SysWOW64 tail.
It is not; it is both. That does not change X2's substance (a descriptor model, or a written
refusal) but it does raise its priority, and X2 should be re-read as an item on the main axis.~~
**Falsified 2026-09-05 by X2, and left here because the reasoning is the reusable part.** "In the
64-bit sample too" was read off this table, and breadth in a table is not presence in code even
when the sweep is function-scoped: a `.pdata` extent runs to the end of the `RUNTIME_FUNCTION`,
which includes the jump table emitted after the body. Measured against a `.pdata`-seeded recursive
descent with **88.22% recall**, `STR` keeps **0** of its 20 sites, `VERR` 0 of 37, `VERW` 0 of 19,
`LTR`/`LLDT`/`SLDT` 0, and `HLT`/`INT1` 0 of 162 and 64. The one survivor is `LSL`, 2 of 3 sites,
both `ntdll.dll`, both the same `mov eax, 0x53; lsl eax, eax` probe of a Windows selector's limit.
So the descriptor group is not on the main axis, it is barely on any axis, and X2 is closed as a
refusal. **The row entries below are left unedited on purpose** — this table is regenerated from
the tool, and editing a generated table to match a conclusion is the defect this file most often
records.

Ranked by **breadth** — files out of 59 — what is left at the top is:

**`cargo xtask coverage` prints two ranked tails, the 32-bit sample first and
the 64-bit one after it, under separate `## Aggregate` headings.** This table
is about the 64-bit tail; reading the first block the command prints — the
32-bit one — is exactly how the AES row below was wrong for one revision
(single-binary AES is a fact about the 32-bit sample, not this one). Read
under `## Aggregate — 64-bit` before taking a number from this command.

| files | encoding | item |
| --- | --- | --- |
| 18 / 18 | `HLT`, `INT1` | ring-0 and debug: outside the claimed set, not gaps |
| 16 | `ENTER` with a nesting level | **check it is real before implementing it** — the refused levels are 117, 153 and 224, values no compiler emits, and the 32-bit sample is a linear sweep with no `.pdata` to scope it. Breadth is evidence only when the sites are instructions. |
| 6 | four `EVEX` ZMM forms | `RefusedByGuard` — P1.6 working, not a gap |
| 5 | `VEX_Kmovw_kr_r32` | AVX-512 mask-register moves; no decision taken yet |
| 5 | `STR` | **X2 — closed as a refusal.** 0 of these 20 sites survive a `.pdata`-seeded descent; see the falsification note above |
| 4 | `EVEX_Vpclmulqdq_zmm…` and the other ZMM forms | `RefusedByGuard` — P1.6 working, not a gap |
| 4 | `VERR`, `VERW`, `LTR`, `LLDT` | **X2 — closed as a refusal**, same measurement: 0 anchored sites of 37/19/17/16 |
| 3 | `EVEX_Vpxord_ymm…` | **the EVEX-only-mnemonic gap described above** — `NoArm`, not `RefusedByGuard`, so P1.6's guard is not what is stopping them |
| 2 | `EVEX_Vmovdqu64_xmm/ymm…`, `EVEX_Vmovdqa64_ymm…`, `EVEX_Vmovdqu8_ymm…` | same item, one binary narrower — the prose above says "2-3 binaries each" and this is the 2 |

SHA-NI and the AES family were the top two rows of this table one wave ago. Both are gone from it
because both landed; the table is regenerated rather than edited, so a row leaving it is the
measurement, not a claim.

- [x] **P1.7 The singletons - done, and they were the broadest real gaps exactly as measured.**
  Landed in two waves, each gated by the differential oracle and each re-measured afterwards
  rather than declared.
  `PSLLDQ` - 13 of 59 binaries, 785 sites - while `PSRLDQ` dispatched two lines away.
  `VMOVD`/`VMOVQ` - 9-12 binaries, 1,665 sites - the scalar-vector boundary, and the one place a
  reflex would have been silently wrong: the legacy pair leaves `DEST[255:128]` alone, the VEX
  forms zero everything above the datum, so the two paths share everything *except* the write
  accessor. Every covering case seeds a non-zero upper lane, without which the test could not
  fail.
  `VANDNPS`/`VANDNPD`, the legacy saturating `PADDS*`/`PSUBUS*` family, and the string compares -
  where the plan named two encodings and the measurement found the family was **two-eighths
  done**: `PCMPESTRI`, `PCMPESTRM`, `PCMPISTRI` and `PCMPISTRM` executed only in their plain
  legacy form, and all six VEX encodings plus the two REX.W ones were missing. The `64` forms are
  a separate `iced` mnemonic, which is why the existing arm never caught them - P1.11's lesson,
  arriving again.
  **`XSAVE`/`XRSTOR`/`XSETBV` was cut from this item and became P1.14, since closed.** It was not
  a singleton with a sibling already in the tree: `isa_surface.expected` recorded
  `FEATURE XSAVE unclaimed [CPUID.(00000001H):ECX bit 26 clear]`, and that bit was clear *by
  decision*. Implementing meant flipping it, which pulled the whole family into the claimed set,
  and it needed an `XCR0` model and the `XSTATE_BV` layout; `XSETBV` is ring-0 and outside the
  claimed set regardless. The bit is now set and eleven encodings entered the claimed set as
  `Executes`; see P1.14 below.
  **Measured after, with `cargo xtask coverage`** - the command M3 built, which is the point of
  having built it:

  | | before P1.7 | after |
  | --- | --- | --- |
  | instructions reaching a dispatch arm | 99.9516% | **99.9554%** |
  | instructions executing | 99.8083% | **99.8121%** |
  | **functions containing a halt** | 910 (0.1095%) | **685 (0.0824%)** |
  | binaries with no such function | 15 of 59 | **18 of 59** |
  | distinct encodings executing (x64) | 78.89% | **80.11%** |
  | distinct encodings executing (x86) | 80.05% | **81.16%** |

  225 fewer functions in shipped Windows binaries now contain something remu64 refuses, and three
  more binaries are entirely clean.
- [x] **P1.8 Crypto — done, all three families.** It was taken broadest-first, because "33% of
  the x64 misses" was a ranking by raw count and this file warns against exactly that two sections
  earlier. By *breadth* the three
  families are not one item: PCLMUL was in 8 of 59 binaries, SHA is in 5, and **AES is in 4** —
  widest at `AESKEYGENASSIST`/`AESIMC`, 3 for the other four. The ordering survives the correction
  (SHA at 5 still outranks AES at 4), but "AES is in one" was the argument for taking it last, and
  that argument was wrong; see the tail-table preamble above for the 32-bit/64-bit trap that
  produced it.
  - [x] **PCLMULQDQ / VPCLMULQDQ — done.** The legacy form, the VEX-128 and the VEX-256, with
    **both** bits that promise them: `CPUID.(01H):ECX` bit 1 covers the first two (with the
    already-set AVX bit), and `CPUID.(07H,0):ECX` bit 10 covers the per-lane 256-bit form. The
    scope was made conditional on the host being able to execute the 256-bit form and settled by
    *executing* one, not by reading the CPU's model name — an unprovable handler behind a set bit
    is the dishonesty this tree spends its effort removing.
    The traps, both invisible to a lazy roster: carry-less multiply is the XOR of shifted copies,
    not `a * b`; and the two selector bits are **not adjacent** — `imm8[0]` and `imm8[4]`, every
    other bit ignored — so `0x00` and `0x11` alone cannot separate a wrong bit from a missing mask.
  - [x] **SHA-NI — done**, all seven encodings behind `CPUID.(07H,0):EBX` bit 29. 5 of 59
    binaries: `SHA256RNDS2` (352 sites), `SHA256MSG1`/`MSG2` (132 each); `SHA1NEXTE`, `SHA1RNDS4`,
    `SHA1MSG1`, `SHA1MSG2` in 4 binaries at 792 sites. The two traps that a careless roster cannot
    see: `SHA1RNDS4`'s `imm8[1:0]` selects one of **four** round functions and constants, so a
    roster at `imm8 = 0` tests a quarter of the instruction; and `SHA256RNDS2` takes an **implicit
    `XMM0`** as its third operand, so a case where `XMM0` is not distinct from both explicit
    operands cannot see the wrong register being read.
  - [x] **AES-NI and VAES — done, and they finished the worst binary in the sample.** Twelve
    dispatch arms behind two bits: `CPUID.(01H):ECX` bit 25 for the legacy and VEX.128 forms,
    `CPUID.(07H,0):ECX` bit 9 for the VEX.256 ones. The 256-bit half was scoped **by execution** —
    bit 9 read back 1 here *and* a real `vaesenc ymm` was run with unequal 128-bit lanes before any
    engine code existed — and that decision was load-bearing: 112 `ymm`-form sites in
    `bcryptprimitives.dll` would otherwise still halt. That binary goes **28 of 1466 halting
    functions (1.9100%) to 3 (0.2046%)**, and the three left are one MMX `PSUBB mm` (P1.13), one
    `RDRAND` and one `RDSEED`, all deliberately out of scope.
    One measured non-trap is worth carrying, because a reader will otherwise look for the test:
    **`SubBytes` and `ShiftRows` commute** — one permutes the sixteen byte positions, the other
    applies the same map to every byte — so "the two swapped" is not a mutation an oracle can
    catch. It is not a mistake. The orders that *are* observable are `MixColumns` against its
    omission and the round key's position relative to `InvMixColumns`.
    It was 4 of 59 binaries, and it was taken last on breadth — correctly, but for a while on a
    wrong reason. `bcryptprimitives.dll` was called "entirely AES-NI"; **measured before this wave
    landed** (`cargo xtask coverage C:/Windows/System32/bcryptprimitives.dll` at `ae0b6d1`, which
    is where those counts are re-derivable — the same command today answers three halting
    functions and none of these encodings), `ADCX`/`ADOX` alone accounted for 2,055 of its halting
    sites (`Adcx_r64_rm64` 1,043, `Adox_r64_rm64` 1,011, `Adox_r32_rm32` 1) against 436 for legacy
    AES and 112 for VAES — ADX outnumbered all of AES and VAES together there by roughly four to
    one. "Entirely this" described crypto as a whole before AES was split out as its own line; the
    word stayed after the referent narrowed to AES alone, without being re-measured.
  This host has `vaes` and `sha`, so every one is oracle-gateable.
- [x] **P1.9 `ADCX`/`ADOX` — done.** Two instructions, and they unblock the bignum path of every RSA and
  ECC routine (3 binaries, 2,823 sites). **The worst binary in the coverage sample,
  `bcryptprimitives.dll`, is dominated by these two — not by crypto** — 2,055 of its halting sites
  are `ADCX`/`ADOX` against 548 for AES and VAES combined (see the AES-NI note above). Two
  instructions is a small item; whoever picks the next task after P1.8 should read this as the
  actual size of what is waiting, not as the size the instruction count suggests.
- [x] **P1.10 FMA — done, and as the whole family rather than the ~16 encodings that occur.**
  The scope below was overridden deliberately. FMA is uniform — four sign variants × three operand
  orders × four types × two widths over one arithmetic core — so the extra encodings cost a table
  row each, not a handler each. And half of it was not a coherent state: **setting
  `CPUID.(01H):ECX` bit 12 is part of the task**, this tree's rule is that a bit promising an
  instruction stays clear until every instruction it promises dispatches, and without the bit the
  family stays outside `isa_surface.expected`'s claimed set so none of the work is measured.
  `VFMADDSUB`/`VFMSUBADD` are in for that reason, despite occurring zero times in 345M
  instructions: the bit promises them.
  **The rounding warning below was exactly right, and is what the task turned on.** `mul_add` is
  fused on this target but rounds under the *host process's* MXCSR. Round-to-nearest uses it; the
  three directed modes are derived exactly from the residual through integer arithmetic, so they
  do not depend on the host's mode at all. Proved rather than asserted: replacing the guest-MXCSR
  read with a hardcoded `Nearest` — the naive implementation — turns exactly one oracle case red,
  and replacing the fused primitive with `a * b + c` turns seven red.
  `isa_surface.expected` 7,090 -> 7,282 `CODE` rows (whole-file 7,259 -> 7,451 lines),
  `Executes` (CODE64) 2,137 -> 2,329, and nothing outside FMA moved. *(Those four numbers are
  the delta P1.10 itself caused and are left as its record. They are no longer the file's size:
  re-taken 2026-09-05 it is 7,340 `CODE` rows in 7,509 lines, with 2,402 CODE64 `Executes`,
  because later waves added rows too.)*

  *The original entry, kept because its warning is the reason this went right:*
  **P1.10 FMA - and only the ~16 encodings that exist.** The old plan called this "the single
  largest thing"; measured, it is **2.4% of the gap and fifth by count** - but **top-tier by
  breadth** (8 binaries including `ucrtbase` and every Rust binary). `VFMADDSUB`/`VFMSUBADD` occur
  **zero times in 345M instructions**, so implementing all 96 encodings would be work aimed at
  nothing.
  **The `mul_add` finding is a trap, not a convenience.** `f64::mul_add` *is* fused here - it
  matches `_mm_fmadd_sd` bit-for-bit over 2M finite triples - but it is a call into the UCRT that
  **follows the host's MXCSR**, and remu64's float arithmetic already inherits the host's rounding
  mode rather than the guest's. So `a.mul_add(b, c)` is correct **only** for round-to-nearest. The
  other three modes need the exact residual (`e = a.mul_add(b, -p)`, exact *because* it is fused),
  a two-sum with `c`, and a round under the guest's mode. **Gate all four MXCSR modes from day
  one** - the naive version passes the default case perfectly, which is precisely P1.4's trap.
- **P1.11 - merged into M1**, which is the same artefact placed where it belongs: before the
  content work rather than after it. The design lesson stays here because this is where someone
  looks for it: "every mnemonic dispatches in all its `Code` forms" **cannot work** - `Pcmpestri`
  and `Pcmpestri64` are different `iced` mnemonics, as are `Xrstor`/`Xrstor64`, so the rule is
  blind to exactly the two cases that motivated it. Keying on `Code` is not a refinement of that
  idea; it is the only version of it that works.
- [x] **P1.12 — done. "Complete" is a measurement now, not a judgement**, and the mechanism is
  `remu64/tests/differential/census.rs`. The definition it enforces:
  > every `Code` in the **claimed set** classifies as `Executes`, `RefusedByGuard(reason)`,
  > `NoArm` or `DecoderRejects`, matching the checked-in file; and every `Executes` is
  > oracle-covered or carries a named in-tree exemption.

  Claimed set = legal in 64-bit mode, legal at CPL 3, in an advertised CPUID family or the
  baseline. **Excludes** ring-0, non-64-bit encodings, XOP/3DNow!/SSE4a, AMX and `UD*` - and counts
  MMX and unmodelled EVEX as *passing* `RefusedByGuard`, which is what makes "refuse honestly" a
  finishable answer instead of a permanent TODO.
- [x] **P1.13 — done. MMX is documented, not implemented.** The state was already coherent - CPUID
  clears `CPUID.(01H):EDX` bit 23 and every encoding that reaches an arm refuses the `MM` operand -
  so the decision was implement-or-document, and **the premise that would have argued for
  implementing is measured false**. The encoding count still lives in `tests/isa_surface.expected`
  and is not repeated here.
  **The 6,373 sites this entry ranked by were a linear-sweep artefact.** Re-taken over the same
  43-binary `SysWOW64` sample: **6,856** sites by linear sweep, of which **one** survives the
  export-anchored decode X3 built, against a baseline predicting ~1,600. Where they are: **6,243 of
  6,856 (91%) are in `WindowsCodecs.dll`**, occupying **28 of its 447 pages of `.text`** in a run
  around RVA `0x4b000`-`0x62000` where **20-61% of every decode on the page is MMX** - a density no
  code reaches and a data blob does. Sampled sites elsewhere are visibly data: an ascending dword
  table, UTF-16 next to a "PSUBUSB", and a byte-identical 40-byte neighbourhood shared between
  `DWrite.dll` and `D3DCompiler_47.dll`. `docs/research/2026-09-02-real-binary-coverage.md` marked
  `Movq_mm_mmm64` "*** REAL" and concluded "32-bit's real gap is x87 and MMX"; the MMX half of that
  is now corrected in place, in §3.3a.
  The alternative, costed: an `MM` register file aliased onto the x87 stack with its tag-word
  interaction, ~100 handlers, and - by M1's CPUID-honesty rule - setting the MMX bit, which pulls
  all 102 encodings into the claimed set at once, exactly as P1.14 says `XSAVE` would. Weighed
  against the 91 exempt CODE64 rows the census already counts as *passing* `RefusedByGuard`, and
  against one measured site in 32.3 M instructions of shipped 32-bit Windows code.
  **Where a user meets the limitation**: `remu64/src/lib.rs`, "What this emulator does not model" -
  not this file.
- [x] **P1.14 `XSAVE`/`XRSTOR`/`XSETBV` - done, and the bit is set.** `CPUID.(01H):ECX` bit 26 was
  clear on purpose: the CPUID-honesty work cleared SEP, MSR and XSAVE so that no bit advertises
  what does not dispatch. Implementing meant setting it, which by M1's design pulls the whole
  family into the claimed set at once, and needed an `XCR0` model and the `XSTATE_BV` header
  layout. `XSETBV` is ring-0, so it is outside the claimed set by the "not privileged" predicate
  whatever else is decided. `FXSAVE`/`FXRSTOR` already executed, and `XSAVEC64`/`XRSTOR64` had
  arms.
  **The plain-bug half is done.** It was recorded as "a hard-coded `0x037F` control word" and was
  larger: every field of component 0 was a constant and `ST0`-`ST7` were not written at all, while
  `XRSTOR64` called the restore "mostly a no-op" — so a guest that saved and restored around a
  call lost its whole FPU stack, silently. Both directions now go through the *one* implementation
  of that layout that `FXSAVE`/`FXRSTOR` already had, and the component mask is respected: the
  eight bytes between the x87 control fields and the ST slots are MXCSR and MXCSR_MASK, so saving
  component 0 is two writes around them, not one across. And MXCSR_MASK itself, which the two
  handlers disagreed about, was settled by executing `FXSAVE` on this CPU — `0x0000_FFFF`, so
  `FXSAVE`'s `0xFFFF_FFFF` was the wrong one — and is now a single constant.
  **What remained, both measured rather than assumed, and both now closed:** component 2
  (`YMM_Hi128`) was **dropped rather than refused** in both directions — `EDX:EAX=7` returned `Ok`
  with `XSTATE_BV=0x3`, so the header claimed YMM was in its initial state; and `CPUID` leaf `0x0D`
  answered zeros at subleaves 0, 1 and 2, so a guest that sized its buffer from it got a 0-byte
  allocation and 576 bytes written over it. Both were the "refuse rather than guess" rule, unmet.

  **Component 2 was implemented, not refused**, because remu64 holds YMM state and the AVX family
  is hardware-verified — refusing is for what the engine cannot model, and that was not this. It
  is 256 bytes at offset 576 holding bits 255:128 of YMM0-YMM15; `XRSTOR`'s component 1 keeps the
  *legacy* XMM write so the two halves of one register file stay separately requestable.

  **The `XINUSE` decision, which a guest reads the header to make.** `XSTATE_BV` is not a copy of
  the request mask: a component in its initial configuration may be omitted and its bit then reads
  0. remu64 reports **`XINUSE` as all-ones** — every requested component is written and its bit is
  set, even when the state *is* the initial configuration. That is architecturally permitted (the
  SDM is explicit that `XINUSE[i]` may be 1 for an initial component), it is the safe direction,
  and it is what this host does for component 0: measured, an `FNINIT` immediately followed by
  `XSAVE64` still came back with bit 0 **set**. So a clear bit in a remu64-produced header means
  "you did not ask for it", never "it happened to be initial".

  **Four things were settled by executing on this host rather than by reading the manual**, which
  is what `tests/xsave_area_test.rs` now re-measures on every run: `CPUID.(0DH,2)` answers
  `EAX = 0x100`, `EBX = 0x240`, so component 2 is 256 bytes at 576; `XSAVE` **merges** into
  `XSTATE_BV` — `(OLD AND NOT RFBM) OR (XINUSE AND RFBM)` — and writes **no other header byte**,
  neither `XCOMP_BV` nor the 48 reserved ones; `XSAVEC` writes both bitmaps and, likewise, none of
  the 48. That last one was a live bug: this engine's `XSAVEC64` zeroed those 48 bytes of a guest's
  buffer, and only running a real `XSAVEC64` over a filled buffer showed it.

  **The formats were established before either arm was touched**, because conflating them is the
  likeliest way to introduce a new silent wrong answer while fixing an old one. At this `XCR0` they
  coincide: compaction packs the extended components named in `XCOMP_BV` from 576 upwards,
  components 0 and 1 live in the legacy region and take no room there, and component 2 is therefore
  always first and never padded (`CPUID.(0DH,2):ECX` bit 1 reads 0). One offset serves `XSAVE`,
  `XSAVEC` and `XRSTOR`; `xsave_and_xsavec_agree_outside_the_header_bitmaps` asserts it rather than
  assuming it.

  **`XCR0` is a fixed invented `0x7`, and every reader of it reads the one constant** — `XGETBV`,
  leaf `0x0D`, and the RFBM masking in all three save/restore handlers. It is invented in the
  `SLDT`/`SMSW` sense and said to be: the host's `XGETBV` answers `0xFF` here, and reporting that
  would promise components this engine does not hold. It is a *constant* because nothing can change
  it — `XSETBV` is CPL-0 and has no arm — and the limitation is stated in `remu64/src/lib.rs`,
  where a user of the crate meets it, rather than only here.

  **What is refused, loudly, is everything else in a header.** `XRSTOR` `#GP`s on an `XSTATE_BV` or
  compacted `XCOMP_BV` naming a component outside `XCR0` (an AVX-512 image, say), on an
  `XSTATE_BV` the compacted image left no room for, on a non-zero `XCOMP_BV` in a standard-format
  image, and on non-zero reserved header bytes. The last two are reachable rather than theoretical
  precisely *because* neither save instruction writes those bytes.

  **The bit was then set, after enumerating what it promises**: `XSAVE`, `XSAVE64`, `XRSTOR`,
  `XRSTOR64` and `XGETBV` all dispatch; `XSETBV` is the fifth and is CPL-0, outside the claimed set
  by the same predicate that exempts `SYSRET`. A second bit went with it — `CPUID.(0DH,1):EAX`
  bit 1, XSAVEC — because `XRSTOR`'s acceptance of a compacted image is conditioned on exactly that
  bit, and this engine has produced and consumed compacted images since long before the leaf
  answered; leaving it clear would have said, one level up, that the pair cannot work. `XSAVEOPT`
  and `XSAVES` stay clear and have no arm. `isa_surface.expected` moved by 13 lines: two `FEATURE`
  rows flip to `claimed`, and **eleven encodings enter the claimed set, all eleven `Executes`** —
  no new `NoArm`, `RefusedByGuard` or `DecoderRejects` at either bitness.

  **The one thing it left open, stated rather than buried: the `CODE64` gap list is no longer
  empty.** The census moved from 2271/0/131 of 2402 to **2271/7/131 of 2409**, and CODE32 from
  290/1838/129 of 2257 to **290/1842/129 of 2261**. The seven are `Xsave_mem`, `Xsave64_mem`,
  `Xsavec_mem`, `Xsavec64_mem`, `Xrstor_mem`, `Xrstor64_mem` and `Xgetbv`. That is the price of
  the bit and it was paid deliberately: the alternative was a clear bit over four instructions
  that dispatch, which is the dishonesty the bit exists to prevent. It is recorded here, in
  `census.rs`'s floor comment, in `differential/main.rs`'s snapshot, in both READMEs and in
  `dual-architecture.md`, because a number left standing after it stopped being true is the
  defect this tree spends the most effort removing.
- [x] **P1.15 the XSAVE family's oracle cases — done.** `differential/xsave.rs`: sixteen cases
  over four tests cover `XSAVE`, `XSAVE64`, `XSAVEC`, `XSAVEC64`, `XRSTOR` and `XRSTOR64`, and
  `XGETBV` carries the named exemption beside them. **CODE64: 2,277 covered / 0 uncovered / 132
  exempt of 2,409** — the gap list is empty again. What the item guessed at and what the host
  actually said are set out under "How it came out" at the end of this entry; the costing below
  is left standing because two of its three predictions were wrong in instructive ways.
  Six of P1.14's seven
  gap rows are writable; the seventh is not, and the difference is the whole item.
  **`differential/x87.rs`'s `the_legacy_save_area` is the shape**: `fill; save; erase; fninit;
  restore; save; erase`, a sequence that *builds* the state it saves so nothing crosses the
  oracle boundary, with erasures bisected rather than assumed. It already proves three of the
  four fields that look incomparable are not — FIP[31:0] is erased and FOP/FDP/FDS are
  *compared*, the ST slots are exact because the sequence loads drawn `m64fp` values, and
  MXCSR_MASK is compared rather than erased.
  **What is this family's own**, and what the item actually costs: `XSTATE_BV` has to be
  normalised between the save and the restore, because the host computes it from *its* `XINUSE`
  and remu64 reports `XINUSE` as all-ones; the header's `XCOMP_BV` and 48 reserved bytes have to
  be zeroed before the `XRSTOR` or **both** engines `#GP` — which is a fact about the format
  rather than an inconvenience; and all sixteen XMM and YMM registers have to be *set* by the
  sequence, since the oracle seeds only the drawn pair and the rest of the host stub's register
  file is whatever it was handed. Two 832-byte images will not fit where two 512-byte ones do,
  so the slot map needs checking before anything is written.
  **`XGETBV` is the row that wants an exemption instead**: the host's `XCR0` is whatever its OS
  enabled — `0xFF` on this machine — and remu64's is an invented `0x7`. A case would pin remu64's
  constant to this host's, which is exactly what the `SLDT`/`SMSW` exemption already refuses.
  Whoever takes this should write that exemption *first*, so the gap list shrinks to six before
  a line of oracle code is written and the two halves cannot be confused.

  **How it came out.** The `XGETBV` half was right and was written that way. Of the three
  "what is this family's own" predictions, one was right, one was unnecessary, and one was
  wrong in a way that mattered.

  * **Right: the header has to be well-formed.** `XCOMP_BV` and the 48 reserved bytes are
    zeroed before every `XRSTOR`, and not zeroing them is a `#GP` on both engines.
  * **Unnecessary: "all sixteen XMM and YMM registers have to be *set* by the sequence".**
    They are set already — by the harness. A `.wide()` case has `gen_state` draw all sixteen
    XMM values *and* all sixteen upper halves, and both engines are seeded with them, so
    component 1 and component 2 are drawn data on both sides with no instruction in the blob.
    The slot map also fitted: 832 + 832 + 512 bytes of noise inside a 0xC00-byte window.
  * **Wrong, and it is the interesting one: "`XSTATE_BV` has to be normalised between the save
    and the restore".** Normalising it would have thrown away the one header field most worth
    comparing — the previous wave's mutation gate survived precisely because nothing varied
    `RFBM` — and it is not necessary. The host's `XINUSE` and remu64's all-ones agree on every
    component that is **not** in its initial configuration, so the rule is to keep the cases
    inside that region rather than to erase the field: no second save may name a component its
    restore has just initialised, asserted in `Trip::blob`, with such a component observed in
    the register comparison and in an `FNSTENV` image instead. `XSTATE_BV` is compared on every
    draw, and injecting `old_bv | XCR0` for `old_bv | rfbm` leaves the flat-`rfbm=7` roster
    **green** while turning six varied-mask cases red — which is the same survivor the previous
    wave's gate caught, reproduced deliberately.

  **And the erasure was one field, not four.** Bisected the way the `FXSAVE` review demanded:
  with nothing erased, `FIP[31:0]` at +8 of each image is the only difference in either
  832-byte image. FOP, `FIP[63:32]`, FDP, FDS, the reserved and software-available tail at
  416..512, all 64 header bytes and all 256 bytes of component 2 are compared.

  **Three live engine bugs, all one misreading.** MXCSR is not state component 1's, and the
  rule that moves it is different for each of the three instructions:
  `XSAVE` writes MXCSR and MXCSR_MASK if `RFBM[1] = 1` **or** `RFBM[2] = 1` (remu64 wrote them
  from inside component 1's arm); `XSAVEC` does **not** share that rule and writes them only
  for component 1 (remu64 had made the two share one condition); and `XRSTOR` of a
  *standard-format* image loads MXCSR from +24 whenever either vector component is requested
  and **regardless of `XSTATE_BV[1]`**, where remu64 installed component 1's initial `0x1F80`
  — while `XRSTOR` of a *compacted* image does follow `XSTATE_BV[1]`, which is a fourth
  distinct rule and is why the two formats now have separate arms. All four were established
  by executing on this host, with three distinguishable MXCSR values in play at once so that
  "loaded", "left alone" and "initialised" are three different answers rather than two.

  A fifth defect is recorded rather than fixed, because the oracle cannot see it: `XRSTOR`
  `#GP`s when the image's MXCSR sets a reserved bit and either vector component is requested,
  and remu64 masks instead — the same choice `FXRSTOR` already makes. A fault inside the stub
  kills the test process, so this is not a case; it is the reason the first run of the roster
  died with an access violation instead of reporting anything.

  **One hand-written assertion was falsified by silicon**, which is P1.15's *other* item (the
  audit further up this file) arriving on its own: `xsave_state_test.rs`'s
  `component_two_and_the_legacy_region_do_not_write_over_each_other` asserted that a
  component-2 request writes no part of the legacy region. It writes eight bytes of it. The
  assertion is now those eight bytes, plus the `XSAVEC` contrast that the oracle round trip
  cannot show.

  **`docs/ROADMAP.md` 3C.8 went with it**, since it is the same bug one level up: the basic maximum
  leaf came down from `0x16` to `0x0D` and the extended one from `0x80000008` to `0x80000004` —
  each the highest that answers anything. See the ROADMAP entry for why lowering beat answering,
  and for the list of leaves whose zero *is* the SDM's "nothing here" encoding.

**Moved:** P1.3's 33 remaining x87 encodings are **no longer Phase 1**; they belong immediately
before Phase 3. They appear in **28-38 of 43 `SysWOW64` binaries** (the integer family,
`FLDENV`/`FNSAVE`/`FRSTOR`, `FBLD`/`FBSTP`), so P1.3's note that "none blocks Stage 6.5" was true
when written and is false for Phase 3.

**And a new x87 item, found by running the oracle hard rather than by reading anything — now
closed.** A full `REMU64_DIFF_ITERS=100000` run - 200 cases, 74 minutes - diverged from the host
once, in `fdiv m64fp`, at iteration 75,466 of 600,000. The cause was not a bug in a handler:
**precision control narrows the significand and not the exponent**, so a result below `2^-1022`
sits in the hardware's 80-bit register as an ordinary normal value and `FSTP m64fp` rounds it a
*second* time onto the subnormal grid, where remu64's `f64` stack rounded once. One ulp, and over
1,000,000 draws per operation at `0x027F` only products and quotients reached it: `FMUL` 3,
`FDIV` 2, and `FADD`/`FSUB`/`FSUBR`/`FSQRT`/`FSCALE` zero.

**The number that mattered was the other one.** At `0x037F` - the control word the FPU powers up
in, `FNINIT` restores, and real x87 code does not change - the engine was one ulp adrift on
**2.18% of `FDIV` and 2.47% of `FSQRT` results**, plus `FDIVR` 0.17% and `FMUL` 0.001%. That is
the regime nearly every program remu64 runs is in, and it was the largest measured correctness
divergence left in the engine.

**All four are now zero, re-taken at `0x037F` after the change.** `FpuState::st_regs` is
`[F80; 8]`: the 80-bit extended format, with `remu64::f80` supplying add, subtract, multiply,
divide and square root over a 64-bit significand under a 15-bit exponent, honoring both the
precision-control and the rounding-control fields, plus the conversions at all three float widths
and all three integer widths. Every operation forms its exact result in a 128-bit significand with
a sticky bit under it and hands that to one rounding routine; the store to `m32fp`/`m64fp` is a
second, separate rounding, which is the half the `f64` engine had.

What that bought beyond the headline figure:

- **The oracle's one-ulp subnormal window is deleted**, along with the `Case::double_rounded_slot`
  that opened it. Nothing in `differential/x87.rs` compares an arithmetic result under a tolerance
  any more.
- **The two pinning tests inverted.** `subnormal_quotient_double_rounds_on_the_hardware` and
  `default_precision_control_double_rounds_on_the_hardware` were written to fail the day the stack
  widened. They did. They are now `..._agrees_with_the_hardware`, same operands, same hardware
  answers, remu64 matching - and each still writes down the value an `f64` engine would give, so
  a regression is named rather than merely detected.
- **The `FLD m80fp` / `FSTP m80fp` census exemption is retired**, taking `CODE64_EXEMPT_CEILING`
  from 132 to 130 and the covered floor from 2,277 to 2,279. Both rows are oracle-covered by
  `x87::eighty_bit_memory_operands`, which also exercises the 80-bit encodings no `f64` can widen
  into. This is the first exemption on that list removed by changing the *engine* rather than by
  writing a case that had always been possible.
- **Three new rosters**: `arithmetic_at_the_default_control_word` (PC = 64, the deliverable),
  `arithmetic_at_single_precision_control` (PC = 24, so the field is tested rather than
  two-valued), and `arithmetic_honors_the_rounding_control_field` (RC, which the arithmetic
  previously could not read at all - every result came out of a host instruction under the host's
  MXCSR). All three green at `REMU64_DIFF_ITERS=100000`, with the whole 49-test x87 file.
- **`FILD m64int` and `FBLD` stopped rounding.** A 64-bit significand holds every `i64` and every
  eighteen-digit BCD value exactly; the `f64` stack held neither. The `fbld; fbstp` round-trip
  case no longer masks its source down to fourteen digits.
- **The `FLD` constants are the ROM's own 80 bits**, not `std::f64::consts` widened;
  `constants_match_the_rom` pins all five against the host.

Three divergences the oracle found in the new code, all real and all fixed: the hardware accepts a
**pseudo-denormal** as an ordinary operand rather than an unsupported one (draw 2); an
**unsupported operand outranks NaN propagation** - the indefinite wins even against a NaN whose
payload the propagation rule would have chosen (draw 43); and `FSCALE` with a scale past `i64` took
the integer indefinite at face value and flushed to zero where the hardware overflows to infinity
(draw 16 of the *existing* `fscale_and_fxch`, which is the old roster catching the new arithmetic).

**And two blind spots the Rule 3 mutation gate found, both closed by better tests rather than by
argument.** Deleting the sticky flag from `f80::round_core` survived 100,000 draws of every roster
in the file, because everywhere the register leaves through an `m64fp` store the second rounding
sits eleven bits above where a sticky tail lives; `fsqrt; fstp m80fp` at PC = 64 removes that second
rounding and kills the mutant at draw 8. Deleting division's `residue != 0` is not reachable by
fuzzing at all - the low 63 bits of the quotient are zero only when `(A << 63) mod B == (B+1)/2`
with `B` odd, which is a 2^-63 event for a drawn pair and *impossible* from an `m64fp` operand,
since a double's significand has eleven zero bits at the bottom - so the witness was solved for and
pinned as `a_quotient_whose_only_tail_is_the_remainder`. A third finding is recorded beside the test
it constrains: **the RC roster cannot catch a wrong precision width**, because directed rounding is
idempotent under a second rounding in the same direction and double rounding therefore does not
happen there at all.

**What is still `f64`, and is documented on `FpuState::st_regs` rather than implied:** the eight
transcendentals (`std` has no 80-bit `sin`, `exp_m1`, `log2` or `atan2`) and `FPREM`/`FPREM1`. The
transcendentals were never bit-exact and are compared under `TRANSCENDENTAL_BOUND`; `FPREM`'s
reduction is exact for every operand pair an `f64` holds, which is every pair reachable from a
memory load, and loses the low eleven bits of an operand built at 64-bit precision in a register.
An exact 80-bit long-division remainder is the obvious next item and is not this one.

**A correction to what this file used to say about the oracle.** "EVEX cannot be assembled by the
current oracle" is wrong twice over. This host executes AVX-512 - `avx512f/vl/bw/dq`, `vaes` and
`sha` all measured true - and `code_asm` can build masked EVEX. The real blocker is much narrower:
the stub transfers XMM/YMM/GPR/EFLAGS/MXCSR but not `k0-k7`; eight `KMOVQ` pairs would make every
EVEX.128/256 masked case oracle-able with no ZMM state at all.
**But there is a trap, measured here:** `CodeAssembler` *silently drops the opmask* and emits the
VEX form by default - `vaddps xmm0.k1(), xmm1, xmm2` assembles to `c5 f0 58 c2`, no mask.
`set_prefer_vex(false)` produces the genuine `62 f1 74 09 58 c2`. An EVEX roster built without that
call would be a VEX roster wearing an EVEX name - the same silent-wrong-test shape the Mode32
decode-back guard exists to catch, and it needs the same guard.

## Phase 2 — PE images (new capability, x64 first; the 32-bit half is **X6**, not free)

`docs/plans/dual-architecture.md` **Stage 5**, six tasks, unchanged: grow the trampoline
region; PE parsing and section mapping with `object` (verified: one crate, `memchr`, already in
the lock, MSRV 1.85); base relocations; `PeProcess` as a second `ProcessTrait`; import binding
to the INT3 trampolines; and the `LoadLibraryExW` oracle.

Deliverable at the end of Phase 2: **`rdex` runs a function out of a 64-bit PE file**, with the
loader checked against the OS loader.

**This heading used to end "x64 only, no 32-bit work needed", which was true of the deliverable
and false as a statement about the finish line.** Loading a PE32 image was planned in neither
Stage 5 nor Stage 6 and did not fall out of them; **X6** below is where it was planned and it has
since landed, with its own oracle and its own — deliberately weaker — claim. The question that
made it worth writing down before 5.4 rather than after (what type `PeProcess` is generic over)
was answered by refusing the type parameter, and the width lives as a value at the three places
it decides anything.

## Phase 3 — the 32-bit process layer

`docs/plans/dual-architecture.md` **Stage 6**, seven tasks. 6.1 first (architecture becomes a
fact the crate reads — it has *zero* callers today), then 6.2/6.3 together (nothing runs until
the address space and the TEB layout are both right), then the ABI.

6.7 is where the i686 fixture lands, and it is what makes the 32-bit ABI claim as strong as the
64-bit one. ~~**Until it does, the tree must say the 32-bit ABI is hand-verified while the Win64
ABI is hardware-verified. They are not the same claim.**~~ **Landed 2026-09-06**
(`rdex/tests/win32_abi_oracle.rs`): the placement is compared against compiler-emitted 32-bit
code run on this CPU through the Mode32 excursion, and the argument counts against the SDK's own
`_Name@N` decoration. The 32-bit ABI is hardware-verified, and the two claims are now the same.

**6.7 is not blocked on anything.** It was written down as awaiting a user decision because it
needs `rustup target add i686-pc-windows-msvc`; that target is already installed for this repo's
pinned toolchain and links and runs a 32-bit executable (re-verified 2026-09-05 — see "Build
targets" above). The item is simply unwritten. An item marked "blocked on the user" while nothing
blocks it is worse than an item marked todo, because it stops being scheduled.

## Phase 4 — performance, and the workload that needs it

**The measurement exists now** (`1f2f6fe`, task 83): `cargo xtask bench` against
`remu64/benches/perf.recorded`. Absolute figures are dated, the dimensionless ratios are gated.
Baseline on the reference host, rustc 1.98.1: **130.78 ns/insn**, 7.65 M insn/s, of which decode
is **17.6%** — not the 29% quoted before it was measured. That reorders everything below.

- [x] **P4.0 The per-instruction `Vec` — done 2026-09-11, `a3c044e`**, and it was worth more than
  the cache below, as this row said it would be.
  `decode_instruction_with_page_boundaries` allocated a fresh `Vec` for every instruction before
  handing bytes to the decoder; a fixed 31-byte stack buffer replaced it. Measured by controlled
  A/B on one harness binary — seven runs against the `Vec`, eleven against the buffer —
  **124.88 → 63.79 ns, 1.96×**, on *every* workload shape, cached or cold, while `decode`,
  `fetch` and `exec_check` did not move. The row's own estimate of 1.73× was 18% pessimistic
  about its own result, which is the argument for a number a command re-takes.
  Its warning held too: the micro-bench prices that allocation at 36.14 ns and removing it bought
  61 — a component measured alone under-prices itself. `benches/perf.recorded` carries both, and
  `tests/decode_buffer_test.rs` is what holds the buffer's size bound honest.
- [x] **P4.1 The decode cache — done 2026-09-11.** `remu64/src/engine/decode_cache.rs`:
  direct-mapped, 4096 entries of one cache line each, keyed on the address and **validated
  against the bytes on every hit**. Measured A/B on the reference host, machine quiet, four
  component workloads unmoved throughout: `hot_loop` **61.68 → 44.67 ns (1.38×)**,
  `straight_line` 65.24 → 47.77 (1.37×), and `cold_line` **65.45 → 72.74, an 11% cost** on code
  that never repeats an address. `benches/perf.recorded` carries the record, the three-way
  table-size sweep, and the injection that shows the number belongs to the cache.
  **The SMC requirement this row carried is met, and it turned out to be the whole design.**
  There is no invalidation list, because there cannot be a complete one: `Engine::memory` is a
  public field over a public trait, and `write`, `write_code`, `map`, `unmap`, `protect`,
  `find_region_mut`'s raw `&mut [u8]`, `CowMemory`'s overlay and `reset_to_base`, and any
  `MemoryTrait` implemented outside this crate can all change the bytes at an address with no
  call the engine sees — as can a `HookManager`, which holds `&mut Engine`. So the cache compares
  the bytes it decoded against the bytes just fetched, and a hit is impossible when they differ.
  `remu64/tests/decode_cache_test.rs` is the gate: fifteen cases, each executing an address,
  changing it, and executing it again. Shown red three ways — validation off (10 of 15 fail),
  the lookup hoisted above `check_executable` (1 of 15, **and nothing else in the 2400-test
  suite**), and the naive lookup-before-fetch (12 of 15).
  Its measured ceiling was 1.59× and the result is 1.38×; the gap is the ~5.8 ns a validated hit
  costs, which is what buys the correctness half.
- [x] **P4.2 `convert_register` → lookup table — done 2026-09-12.** The shape this row asked for
  was right and **the line it named was wrong**, which is kept here rather than edited away.
  `exec_check` is `MemoryTrait::permissions`, the lookup behind `check_executable`; there is no
  register in it. The row took the largest component line in a profile and attached the nearest
  open change to it. The lines this moves are `hot_loop` and `straight_line`.
  What the conversion compiled to, read from the assembly: 147 `Ok(Register::X)` arms plus one
  that builds a `String`, returning a 32-byte `Result`, too large to inline, so each of ~460 call
  sites paid a `call`, a 96-byte SEH frame, an **indirect jump through a 180-entry jump table**
  and a store into the caller's `Result` slot. Splitting it into `map_iced_register` — a
  `const fn` returning `Option<Register>`, every arm *and the default* a constant — plus a
  `#[cold]` error builder is the condition under which LLVM emits a **data** table: five
  instructions, no stack frame, a 256-byte table in `.rdata`, and small enough that
  `convert_register` now inlines everywhere.
  Measured by A/B **alternating between the two versions**, fifteen attempts per arm, the harness
  refusing 8 of 15 in each, medians of the 7 believed runs' fastest passes: `hot_loop`
  **47.67 → 43.71 (1.09×)**, `straight_line` 51.59 → 46.45 (1.11×), `cold_line` **unmoved**
  (80.39 → 80.09), and `decode`/`fetch`/`exec_check` within 1.5%, which is what says the win is
  in the engine and not in the host.
  **The cost is `inst_bytes_buf`, +7.4%**, a workload with no register in it either: the two arms'
  distributions do not overlap, and it is code layout in the shared bench binary, the same effect
  `benches/perf.recorded` already records from the harness side. Three ratios moved and the record
  moved with them in this change; `straight_vs_hot` correctly did not.
  `register_map_tests` in `src/engine.rs` holds the rewrite honest by checking all 256 iced
  discriminants against the *names* rather than against the arms, and was shown red three ways.
- [x] **P4.3 Stage 7 — done 2026-09-07**, all four of the primitives this row names, each verified
  against the engine rather than against its own format:
  - **CPUID/RDTSC hooks** — `c9c7e43`. `HookManager::on_cpuid`/`on_rdtsc`, with
    `Engine::cpuid_default`/`tsc_default` so a hook starts from the engine's answer. No default
    moved; `isa_surface.expected` byte-identical. Wiring `RDTSCP` found that it delegated to
    `execute_rdtsc` and would have told the hook the wrong instruction. A follow-up (`a95e25c`)
    corrected the brand string, which read **`AMD46`** — the digits transposed across the register
    boundary, so each word looked right alone and only decoding sixteen bytes as text showed it.
  - **The synthetic PEB** — `a8f960a` (X8), eight fields modelled by measurement and every other
    refused by name.
  - **The machine-readable state delta** — `fda7e23`. `remu64/src/trace.rs`, including the memory
    accesses the tracer had been seeing and discarding. Zero new dependencies. The schema was
    settled by writing the consumer, which found that "take the last `Rflags` write" is wrong: a
    *correct* delta can contain no flag record at all, and the absence is information.
  - **`RemoteMemory`** — `d55254e`. The protocol had a server and no client. Its six serialisation
    tests were green throughout the years it had none, and stayed green under an injected client
    that reported success for writes the peer refused — this row's own demonstration of rule 4.

  **What Stage 7 still does not have is the workbench itself**: these are the primitives it was to
  be built from. The decode cache and the SMC gate were the remaining prerequisites and both
  landed with P4.1 above; a preset that makes CPUID *look* like real silicon was deliberately not
  built — see `c9c7e43`'s message for the five anti-analysis surfaces it would leave open.

## Phase 5 — the things that make it a product rather than a program

- [~] **P5.1 CI — decided against, and this is now settled rather than deferred.** The
  repository is private and stays private; the build is local. That is the user's call and it
  closes the question rather than parking it.
  What follows is not "no gate" but "the gate is `cargo xtask gate`, run before every push by
  the `pre-push` hook". That arrangement is stronger here than most CI would be, and the reason
  is specific: this host **is** the oracle's reference CPU, so a local run is the real check
  rather than a proxy for one — and the gate already *refuses to start* on a machine that
  cannot execute the oracle, which is the failure mode CI would otherwise hide.
  The obligations that fall out of that, and which replace the CI line item:
  every clone must run `git config core.hooksPath .githooks` once (it is in README.md, because
  CLAUDE.md is gitignored here); `--no-verify` stays a deliberate escape hatch and never a
  habit; and every new oracle gets a strict-mode variable in the gate's test step plus a
  `preflight` term, so a green run can never mean a skipped oracle.
  The CI recipe stays at the bottom of `docs/ROADMAP.md` for whoever revisits this.
- [x] **P5.2 `#![warn(missing_docs)]` and crate-level `//!` overviews on all four crates.** A
  library nobody can read the API of is not a library. **Done 2026-09-08, `6b104b4`.** 550
  undocumented public items measured with `cargo rustc -p <crate> --lib -- -W missing_docs` (not
  `RUSTFLAGS`, which propagates to dependencies and counted 349 for a crate with one enum);
  all four now print **0**, as does `rdex --no-default-features`, and the lint went on each root
  only after that crate was clean. The deliverable was the partition, not the zero: 346 written,
  148 exempted by one argued `#[allow]` on `Register`'s variant list, 20 deleted and 19 narrowed
  — 39 items of public surface that no longer exists or is no longer public, including `HookType`
  and its ten variants, which nothing in the workspace referenced. Reading them found eight
  defects, reported not fixed; the live one became task 78.
- [~] **P5.3 `rustfmt.toml` / `clippy.toml` — decided against, and the condition it waited on no
  longer exists.** The row said "once CI enforces them"; P5.1 settled that there is no CI, so the
  question is not deferred any more, it is answerable. Answered 2026-09-10.
  Measured first: neither file exists in the workspace, and **both tools are already enforced** —
  `cargo xtask gate` runs `cargo fmt --all --check` and
  `clippy --workspace --all-targets -- -D warnings` before every push, which is more than a
  config file would do. A config file does not add enforcement; it changes *defaults*.
  So the question becomes "is there a default we want changed", and the honest answer is no:
  nothing in this tree has been reformatted against the grain of `rustfmt`'s defaults, and no
  clippy lint has been silenced workspace-wide — the one `#[allow(missing_docs)]` and the one
  `#[allow(unsafe_code)]` are both argued at their site, which is where an exception belongs and
  where a `clippy.toml` would have hidden it.
  The one non-cosmetic setting a `clippy.toml` carries is `msrv`, and it would be redundant:
  clippy reads `rust-version` from the workspace manifest, which is set to `1.98`.
  **What would reopen this:** a formatting rule the team actually wants that `rustfmt` will not do
  by default, or a clippy threshold worth setting once rather than allowing per site. Neither
  exists today, and inventing one to close a row is how a project acquires configuration nobody
  can explain later.
- [x] **P5.6 Done 2026-09-08 (`a6c280d`), and the premise was incomplete: the git dependency was
  pinned by `rev` and made optional behind a default-on `pdb-symbols` feature, so `rdex` publishes
  without it and keeps its behaviour by default. The gate gained a fifth step, `clippy-no-pdb`,
  which builds `rdex --no-default-features` so the disabled path cannot rot. What the item did not
  say is that `rdex`'s publishability cannot be observed until `remu64` is published — the dry run
  now fails on "no matching package `rdex` found", the inherent ordering, not on a manifest defect.
  Every path dependency in the workspace carries a version as of `852e67f`. Original item below.**
  `rdex` cannot be published, and nothing in this plan said so.** `rdex/Cargo.toml:17`
  carries `pdb = { git = "https://github.com/trumank/pdb", version = "0.8.0" }` — a **git**
  dependency, with no `rev`, `tag` or `branch`. Two separate consequences, and both are
  production-shaped rather than cosmetic:
  - **`cargo publish -p rdex` cannot succeed.** crates.io refuses a dependency sourced from a
    repository, and `rdex` has no `publish = false` — unlike `xtask` and `remu64-coverage`, which
    say so deliberately — while `[workspace.package]` carries `license`, `keywords` and
    `categories`, so publishing is plainly intended. Confirm with
    `cargo publish --dry-run -p rdex` before deciding anything; the answer decides the item.
  - **The build is reproducible only by accident.** `Cargo.lock` pins the commit
    (`7053e702967a70f87c7a1d6598ad9a1edf6f62d1`), and a lock file is the right place for that in
    a workspace with binaries — but a bare `git =` with no `rev` means `cargo update` silently
    moves to whatever the branch tip is that day, in a dependency that parses **PDBs**, i.e.
    attacker-influenced input. Pinning `rev` in `Cargo.toml` costs one line and removes the
    silent-move failure entirely.

  Three answers are defensible and the item is to pick one **in writing**: pin the `rev` and
  accept that `rdex` is a workspace binary rather than a publishable library (mark it
  `publish = false`, the way the other two non-publishable crates already do); vendor the fork;
  or move the PDB symbolizer behind a feature so the core crate publishes without it. What is not
  defensible is leaving a publishable manifest that cannot be published and a dependency that can
  move under the tree.
- [ ] **P5.4 The TUI's open items** (`docs/ROADMAP.md` Tier 4): breakpoints, editable state, a
  memory panel. The `Duration::ZERO` busy-poll this row also named was fixed on 2026-09-11
  (`9759bdc`; see "P5.4, and a TODO file that was lying about three of its five rows" below).
- [x] **P5.5 — done. `EngineMode::Mode16` is documented as flat-model-only**, in its own doc
  comment and in `remu64/src/lib.rs`'s "What this emulator does not model", which is where a user of
  the crate meets it. The three facts this item rested on were re-verified rather than quoted:
  **zero tests** (`grep -rn "Mode16" --include=*.rs` finds four hits in `engine.rs` and three in
  `differential/main.rs`, all three of the latter prose — nothing constructs the variant); **no
  segment-base model**; **nothing in the workspace uses it**.
  A fourth fact matters more than those three, and **it was already in the tree, in
  `docs/plans/dual-architecture.md` 4B.8** — re-verified here rather than discovered, which is why
  this decision cost an hour instead of a day. `get_segment_base`
  reads `cpu.segments.<seg>.base` and is consulted **only when the instruction carries an explicit
  segment prefix**, while `CpuState::write_reg` for a segment register writes `.selector` and never
  `.base`. So in `Mode16`, `mov ax, 0x1234` / `mov ds, ax` changes nothing, and a following `[bx]`
  resolves to `BX` where hardware gives `DS * 16 + BX` — wrong addresses, no error. The doc says
  exactly that.
  What `Mode16` *does* is now stated exhaustively, because it is short: a 2-byte stack slot, 16-bit
  decoding, and addresses masked to 16 bits. Those are the only three places the whole engine
  consults `EngineMode` at all.

---

## The 32-bit axis, end to end — written down because it was being carried implicitly

Every phase heading above is about 64-bit work, and 32-bit has been arriving as a side effect:
a handler shared between the modes, an expectation file that happens to have a `CODE32` half. That
is not a plan, and the claim table below was overstating the result. This section is the 32-bit
axis stated on its own terms, with the measurement each item rests on.

### Where it actually stands

**The ISA is not the weak half.** `cargo xtask coverage` over the 43-binary `SysWOW64` sample,
re-taken 2026-09-05: **85.2740% of distinct encodings execute** (996 of 1,168) — close behind the
64-bit sample's **85.6275%** (1,269 of 1,482) — and 99.8546% of instructions reach a dispatch arm.
(The previous revision of this paragraph said 85.10% and 85.57%; both moved with the tree and both
are re-taken here rather than carried.) **Read the 32-bit figure with X3's discount**: its
denominator is a linear sweep, and 99.3% of the sites in its *tail* are data, so the encodings
counted as missing are mostly not missing — which flatters neither number, but does mean the gap
between the two halves is smaller than even these figures suggest. It was *ahead* before the AES wave — **84.59%
against 84.35%** — and AES-NI being commoner in the 64-bit binaries is what moved that sample
past it. The two are within half a point of each other either way.
(**The earlier revision of this paragraph said "84.34% against 84.36%", which is two mistakes in
one clause**: 84.34% is the *64-bit* figure at that commit, taken from the wrong one of the two
ranked tails `cargo xtask coverage` prints — the exact misreading the warning three lines under
the tail table exists to prevent — and the sentence then called the smaller number "ahead". Both
were caught by re-measuring at `11f9ee9` in a throwaway worktree over the identical 43-binary
sample, 32,278,742 instructions in both runs: 988/1168 = 84.5890% at 32-bit, 1250/1482 = 84.3455%
at 64-bit.)
`isa_surface.expected` records **2,257 encodings executing in `CODE32`** against 2,402 in
`CODE64`.

**What is weak is that almost none of it is proven in its own mode.** The differential oracle runs
only a small fraction of its tests in `EngineMode::Mode32`, and the census prints the fraction on
every run under two floors — **read it there, not here.** (At the time of writing, 2026-09-05: 22
of 398 tests, 339 distinct cases, and 290 of 2,257 `CODE32` `Executes` rows covered. Those digits
are quoted only so a reader knows the order of magnitude; they move with the tree and the
authority is `cargo test -p remu64 --test differential census -- --nocapture`.)

**The count in this paragraph has now been wrong twice, and both times the way it was wrong is
the reusable part.** It was first "8 of 269" — a count of `Case::mode32`/`Case::string_mode32`
**constructor call sites** found by `grep`, one of them inside a comment. The tests that actually
run in Mode32 were nine, because `strings.rs` reaches one helper from four tests and `decode.rs`
from two; the nine were established by **instrumenting `Harness::run_mode32_case` to print the
test thread's name** — by execution, not by grep. It was then left at "9 of 269" while the suite
grew past it, which is the *second* failure and the plainer one: a hand-carried figure beside a
generated measurement goes stale, and X1 exists precisely so that this number does not have to
live in prose. Everything the oracle does not reach in Mode32 proves the *shared* handler in
64-bit mode. That is real evidence for the arithmetic, and no evidence at all for the places
32-bit differs: default operand and address size, the address-wrap semantics, segment-relative
addressing, and every flag whose width depends on the mode.

So the honest statement is: **the 32-bit ISA is dispatched and asserted; it is hardware-proven
only where those Mode32 cases reach.** The claim table at the end of this file said "hardware" for
every phase; it now says what is true.

**The machinery to fix that already exists and was the hard part.** Stage 4A built a
compatibility-mode excursion — a 64-bit thread far-jumps into selector `0x23`, runs 32-bit code,
returns through `retf` — measured at 200,000 round trips at 53 ns, executing `DAA`, an opcode that
cannot run in 64-bit mode at all. Adding a case to it is cheap. **When this paragraph was written
nobody had been adding them; that has partly changed** — X1 and the batch waves since have taken
the Mode32 count from the 9 tests this paragraph was written against to **22**, running **339**
distinct cases, with a floor under each. What has *not* changed is the shape: the census reads
**290 of 2,257** covered rows at `CODE32` against **2,271 of 2,402** at `CODE64` (re-run
2026-09-05), and X9 below is the item that decides what the rest is owed.

### The work, in the order the measurement suggests

- [x] **X1 — done. Mode32 coverage is a number the suite prints, with two floors under it.**
  `remu64/tests/differential/census.rs`. **Do not repeat the figure here** — it is printed on every
  `cargo test` and the file is the authority; a hand-carried count beside a generated measurement
  is this project's most-repeated defect. What is worth recording is how it went wrong twice, since
  both are reusable:
  - It was first written down as **8**, by counting `Case::mode32` constructor call sites, one of
    them inside a comment. The number of *tests* was 9, because two rosters reach one constructor
    from several tests each. **Count executions, not source text.**
  - The first mechanism then counted *tests* only, and a reviewer falsified its own documentation
    by deleting twenty of twenty-one cases from one test: the test still reached the path, so the
    count held and the suite passed. It now counts `test`+`case` pairs too, with a second floor.
    **A coverage ratchet must ratchet on the unit that can shrink**, which is rarely the unit that
    is easiest to count.

  The cases went to the three places the modes genuinely differ — the four-byte stack slot,
  `PUSHA`/`POPA` (the only instructions here no 64-bit oracle could run at all), and the
  counter-register branches. Two candidates were **measured and rejected**: ECX cannot be told from
  RCX in this oracle at all (upper halves zero by construction, comparison masked to 32 bits — so
  what `counters32.rs` separates is ECX from **CX**), and `Leavew`/`Enterw` decode identically in
  64-bit mode leaving only an unreachable stack-pointer wrap. Both rejections were re-proved by the
  reviewer's own mutations rather than accepted.
- [x] **X9. Decide what the uncovered `CODE32` rows are owed** — a rule, not a case each. **Closed 2026-09-17: the residue is empty.** `differential/mode32_residue.rs` ran the last nine reachable rows in the mode (`UD2`/`IRETD`/`IRETW` as faulting cases, `LDMXCSR`, the XSAVE trio, the two EVEX mask-destination compares) and the two `66`-prefixed `SGDT`/`SIDT` rows joined the host-state exemption. Running FXSAVE/XSAVE in the mode found what the twin rule structurally cannot — outside 64-bit mode the hardware neither saves nor restores `XMM8`–`XMM15` and leaves their bytes untouched; remu64 wrote zeros — and both handlers are fixed. Census on that commit: **CODE32 577 covered / 1558 twin-covered / 132 exempt / 0 residue of 2267**; the command prints the live figure. The history below is kept for the arc. The rule is a machine check (`differential/mode_probe.rs`); the numbers before closure, re-taken 2026-09-13 by task 114 on top of `8f8f232`: **514 covered** (was 496), 1,622 uncovered of which **1,564 are twin-covered**, and a **58-row residue** (was 74) — 49 with no twin row, 3 `IRET`/`UD2`, 6 whose twin is covered only as scaffolding, and **0 `moffs`**, that class now being empty. Task 114 closed 16 of the 74 with cases that run in the mode and found that two of the three arguments the 74 rested on were untested claims rather than measurements: the `moffs` six were writable all along, and the ten `PUSH Sreg` rows were held back by a sentence about the excursion's selectors that is wrong about five of the six. What is left is argued in `mode32_forms.rs`, and the 47-row 16-bit-branch block is argued there **and** pinned against the SDM in `remu64/tests/mode32_near_branch_test.rs`, since the oracle cannot reach it. 146 of the 147 rows closed were x87, run in the mode rather than promoted from a CODE64 twin, because the stub transfers no FPU state and no x87 CODE64 row can be a case's whole blob. **Do not hand-carry those five numbers**; `census.rs` prints them.
  (1,838 when this was written; P1.14's four 32-bit XSAVE rows are the difference.)
  With the CODE64 gap list down to P1.14's seven rows, the census's remaining number is the 32-bit one,
  and taking it literally would be a mistake: the great majority of those rows reach a handler that
  is **mode-independent**, whose CODE64 twin is already oracle-covered, and a second case for it
  would draw different bytes to exercise identical code. Six waves have each taken the twins that
  were cheap — 55 in the last one — and the honest finish is a **written rule** ("the handler is
  mode-independent and its CODE64 twin is covered") applied as a *classification* in `census.rs`,
  **plus the rows that are simply unwritten and should say so** — the review of the final batch moved
  the 14 `CODE32` segment-read rows out of an exemption and into the gap list for exactly that
  reason, which is why this number went *up* by 14 while the tree got more honest, not less,
  plus real cases only where the modes genuinely differ. `X1`'s Mode32 work already found what that
  second set looks like: address and operand-size defaults, the stack slot width, `PUSHA`/`POPA`,
  the counter-register branches. **The trap to avoid is inventing a third classification that
  quietly means "assumed"** — the EVEX exemption on this branch was exactly that, and it hid 500
  rows and two real engine bugs. Whatever the rule is, it must be checkable, and a row it covers
  must be one a reader can follow to a twin by name.

  **Re-scoped 2026-09-05: the rule is designed, the residue is measured, and it is one wave.** The
  design and its argument are in `.superpowers/sdd/production/task-31-report.md`; what belongs here
  is the four things a planner needs.

  *The twin relation is free, and easier than this entry assumed.* Both halves of
  `isa_surface.expected` are keyed on the same `Code` enum, so for **2,101 of the 2,257** CODE32
  `Executes` rows the twin is not an analogous encoding — it is literally the same variant listed
  twice. No mnemonic matching, no handler-identity analysis: a reader follows `CODE32 Add_rm32_r32`
  to `CODE64 Add_rm32_r32` by reading it, and the census's lookup is a set intersection over
  identical keys.

  *"Mode-independent" must be executed, not asserted.* The proposed mechanism is a
  **mode-equivalence probe**: the same bytes, run by remu64 at `Mode32` and at `Mode64` from
  identical state, must produce identical state. That composes soundly with the CODE64 case
  (hardware-verified twin + measured mode-equivalence = verified in Mode32), and it ejects a row
  the moment a handler gains a mode dependence, whatever file that dependence lives in. It is cheap
  because the static half is small: **`EngineMode` is read in exactly three places in the whole
  engine, and only two of them are live** — `Engine::stack_width` (which masks the *stack pointer*,
  not the slot: the slot comes from iced's `stack_pointer_increment`) and the decoder's bitness.
  The third, `calculate_memory_address`'s `CodeSize::Unknown` arm, is dead: iced stamps
  `code_size()` from the decoder's bitness, so `Unknown` never occurs on a decoded instruction and
  mutating that arm alone changes nothing observable. The address mask is really driven by
  `inst.code_size()`, which the mode reaches through the same bitness — which *strengthens* this
  argument: mode-dependence is two named functions and one decoder parameter, not 1,838 handlers
  to audit. Both live consults are executed by `tests/mode16_semantics_test.rs`.

  *The residue, measured against the live gap list* (`the_oracle_covers_what_it_claims_to`, this
  tree):
  ```
  1,838 CODE32 gap rows
    110  have NO CODE64 Executes row with the same Code at all
  1,728  have one — of which 155 are covered only as scaffolding inside another
         case's blob, and 1,573 as a case's own subject
  ```
  **The 110 are exactly the categories X1 named**, arriving as a list the census generates rather
  than one somebody wrote: the eight `_82` group-1 aliases; `Arpl_rm16_r16`; near `CALL`/`JMP`/`RET`
  at 16- and 32-bit widths; the whole `Jcc` family at `rel16`/`rel32_32`/`rel8_16`/`rel8_32`;
  `Jcxz_rel8_16`, `Jecxz_rel8_16` and the six `Loop*_rel8_16_{CX,ECX}`; `Inc_r16`/`Dec_r16`;
  `Push_rm32`/`Pop_rm32`; the twelve `Pushd_`/`Pushw_` segment forms; and
  `Sgdt_m1632_16`/`Sidt_m1632_16`. Of the 1,573 subject-twinned rows only **ten** touch the stack,
  so `stack_width` removes ten rows and not a category; and the address-size axis is one
  implementation covered once, not per row. **Residue: 120 rows on the lenient reading, 275 if a
  scaffolding-only twin does not count as a twin.** That is a wave, and this entry could not say so
  before.

  *It must not be counted as covered.* Twin-coverage is not an exemption (an exemption says no case
  can be written; this says a named case exists and applies in this mode) and must have its **own
  floor** in `census.rs`, separate from `CODE32_COVERED_FLOOR`, so that twin-coverage shrinking is
  as loud as case-coverage shrinking. The one residual risk, stated rather than buried: if
  *hardware* differs between the modes while remu64 is uniform, the probe says "equal" and nothing
  goes red — which is why the exclusions above must stay structural (no twin / touches the stack /
  address-mask probe) and never become a hand-written list.
- [x] **X2 — done. `LAR`, `LSL`, `VERR`, `VERW` and `STR` are refused, and the refusal is now
  argued where the state that would back them lives** (`remu64/src/cpu.rs`, on
  `DescriptorTableRegister`) and where a user of the crate meets it (`remu64/src/lib.rs`, "What
  this emulator does not model"). No engine change: all fifteen encodings already classify `NoArm`
  in `isa_surface.expected`, i.e. they reach the dispatch match's fall-through arm and halt with
  `UnsupportedInstruction`. **None of the five invents an answer**, which was the urgent half of
  this item and does not exist.
  Three measurements decided it, and the third falsified this file's own priority note.
  1. **An explicit refusing arm would make the tree look *more* covered.** `isa_surface.rs`
     recognises `NoArm` by the fall-through arm's exact payload, so a named arm returning any other
     refusal classifies as `Executes` — "a handler ran, to its own error" — and moves all fifteen
     rows into the claimed, oracle-owing set. The fall-through arm *is* the right mechanism; the
     decision belongs in prose beside it.
  2. **The oracle cannot hold a descriptor model honest.** `tests/differential/mode32.rs`'s `lar`
     already reads a selector's rights on the host, so that half is cheap — but the host's GDT is
     kernel memory and unreadable at CPL 3, and `LAR`/`LSL` return rights and limit and never a
     base. A case could only check `LAR` against `LAR`, or build a synthetic table the host cannot
     be given. This is the `SLDT`/`SMSW` finding with a whole table instead of one constant.
  3. **The real-binary count collapses under X3's anchoring — at *both* widths.** Re-taken: 605
     sites across the five, 13-16 of 43 files by *linear* sweep — and **one** anchored site,
     against a baseline predicting ~141. They are jump-table bytes.
     **The 64-bit half had to be measured separately and was**, because the x64 sample is
     function-scoped and X3's discount does not apply to it — this file's own tail table listed
     `STR` at 5 of 59 binaries and `VERR`/`VERW`/`LTR`/`LLDT` at 4, and said on that basis that X2
     "should be re-read as an item on the main axis". Against a `.pdata`-seeded descent with
     **88.22% recall** (58,671,763 of 66,503,244 function-scoped instructions): `STR` **0** of 20
     sites, `VERR` **0** of 37, `VERW` **0** of 19, `LAR` **0** of 4, `LTR`/`LLDT`/`SLDT` **0**, and
     `HLT`/`INT1` **0** of 162 and 64 — `.pdata` extents include the jump tables that follow a
     function body, so a function-scoped sweep carries data too, just far less of it.
     **The one exception is real and it argues the same way.** `LSL` is 2 of 3 sites anchored, both
     in `ntdll.dll`, and both are one idiom: `mov eax, 0x53; lsl eax, eax; jnz …` on the way to
     `gs:[0x1860]` — reading the limit of a Windows-specific selector. The right answer is a
     platform constant remu64 cannot know, which is the `SLDT`/`SMSW` case exactly, so halting is
     right and inventing a limit would fingerprint a machine this is not.
  The alternative, costed: a GDT/LDT walk over guest memory (selector → table → index, TI bit,
  limit check, RPL/CPL/DPL, rights mask, ZF polarity), a `tr` field for `STR`, five handlers and
  hand-written SDM tests — ~400 lines, buying correct behaviour for a guest that builds its own
  table (nothing in this workspace does) in exchange for turning fifteen loud halts into quiet
  wrong branches for every guest that does not, since an empty GDT fails every selector's limit
  check.
- [x] **X3 — done. `BOUND`, `LES` and `LDS` are data, and so is essentially all of the rest of
  the 32-bit tail: 99.3% of its sites are bytes an anchored decode never touches.** Do not
  implement them; do not rank anything by that table again without the discount.
  Measured by **anchoring**: each 32-bit image re-swept by recursive descent from its export
  directory and entry point (every seed a symbol the linker published), then every site the linear
  sweep reports classified against what the anchored decode found at the same byte.
  **23.33% of all 32.3 M linearly-swept instructions are anchored instruction starts** — that is
  the baseline, an exports-only anchor having low recall — against **0.73% of the 53,642 sites in
  the 172-row tail** (390; 243 after excluding instructions that begin inside a relocated dword).
  A ~32x over-count. `Bound_r32_m3232` keeps 253 of 24,210; `Les`/`Lds` 11 of 6,056 and 28 of
  5,827; `Hlt` 6 of 4,929 in what were 40 of 43 *user-mode* DLLs; `Lldt`/`Ltr`/`Clts`/`Wbinvd`/
  `Invd`/`Wrmsr`/`Getsecd`/`Sysretd` keep **zero** of 584 (200/156/63/48/29/10/19/59).
  **Two things this plan said about the mechanism were wrong**, and both were wrong in the same
  direction — assuming the decoder loses synchronisation. It does not: sweeping from +0/+1/+2/+3
  moves the totals by 83 instructions in 32.5 M (x86 re-synchronises within a few bytes, so the
  brief's start-offset test cannot discriminate and should not be re-run expecting it to), and the
  anchored and linear decodes disagree about an instruction boundary 235 times in 32.3 M. Nor can a
  VEX prefix be misread as `LES`/`LDS`: a correctly-positioned `C4`/`C5` always has `mod == 11` in
  the next byte. The real mechanism is **switch jump tables, literal pools and data blobs inside
  `.text`** — an absolute code address in an image based at `0x10000000` is stored as e.g.
  `46 79 62 10`, so a sweep landing on the `62` reads `bound edx, [eax]` and again four bytes
  later. These counts measure how much table data points at pages `0x1062xxxx`/`0x10C4xxxx`/
  `0x10C5xxxx`.
  **Where it is written down, so this cannot be re-chased:** `remu64-coverage/src/main.rs`'s "How
  much noise, measured"; `report::render_tally`, which now prints the discount above any linearly-
  swept tail with a unit test pinning it in both directions; and
  `docs/research/2026-09-02-real-binary-coverage.md` §3.3a.
  **Anchoring was deliberately *not* adopted as the tool's sweep**: 23.33% recall would compute
  every 32-bit percentage over less than a quarter of the code, and adding base-relocation seeds
  re-imports the noise wholesale (a reloc-seeded descent recovers 25,551 of the 36,153
  `BOUND`/`LES`/`LDS` sites by falling through past non-returning calls into the tables). A sound
  version needs a data-in-code filter, which is a project and not a wave.
- [x] **X4. The process layer — done 2026-09-06, all seven tasks of `docs/plans/dual-architecture.md` Stage 6.** This is
  where "32-bit" stops meaning instructions: architecture as a fact the crate reads (6.1 has *zero*
  callers today), the address space and the 32-bit TEB layout together (6.2/6.3 — nothing runs
  until both are right), then the Win32 ABI, and 6.7's i686 fixture, which is what makes the
  32-bit ABI claim as strong as the 64-bit one. ~~**Until 6.7 lands the tree must say the 32-bit
  ABI is hand-verified while the Win64 ABI is hardware-verified. They are not the same claim.**
  6.7 itself is **not blocked** — the i686 target is installed for the pinned toolchain (Phase 3
  and "Build targets" above); it has simply not been written.~~
  **6.5, 6.6 and 6.7 landed 2026-09-06**, so the ABI half of this item is closed and the 32-bit
  ABI is hardware-verified — `rdex/tests/win32_abi_oracle.rs`, gated by
  `RDEX_REQUIRE_WIN32_ABI_ORACLE`. **All seven of Stage 6's tasks have now landed** — 6.1 and
  6.2 in `4b585d9` (row 11), 6.3 and 6.4 earlier this session, 6.5–6.7 in this wave — so this
  row's own parenthetical about `get_architecture` having *zero callers* is stale, and so is the
  unticked box on 6.1/6.2 in the Stage 6 list, which nobody went back to.
- [x] **X5 — done, with P5.5.** `EngineMode::Mode16` is documented as flat-model-only, on the enum
  variant and in `remu64/src/lib.rs`. The three facts were re-verified, and the fourth that decides
  it — loading a segment register writes the selector and not the base, and no base is added to a
  reference without an explicit segment prefix, so `DS:[BX]` resolves to `BX` — was **already
  recorded in `docs/plans/dual-architecture.md` 4B.8**, which is now closed too. See P5.5 above for
  the detail; the decision is recorded there and in the code, not in a report.

## The finish line is a 2×2, and one of its cells is in no plan item

The deliverable everything else serves is: **`rdex` runs a function out of a minidump or a PE
file, at either width.** That is four cells, and writing them out is what showed that one of them
is planned nowhere.

| | dumps | PE images |
| --- | --- | --- |
| **x64** | **done** — `MinidumpLoader`, `CowMemory` over a read-only dump, Win64 ABI hardware-verified | **Phase 2 / Stage 5**, six tasks, planned in full |
| **x86** | **refused honestly, planned as Stage 6** — `minidump_loader.rs:279-287` bails on any `processor_architecture` but `AMD64` with a named reason | **planned nowhere** — see below |

The bottom-left cell is in good order: it is refused rather than answered wrongly, and Stage 6
is what changes that. **The bottom-right cell is the gap.** Stage 5 opens with "No 32-bit work is
needed for any of it", which is true of *its own* deliverable and was never a claim about the
finish line; Stage 6 is titled "the 32-bit process layer" and its seven tasks are the process
layer — architecture, address space, TEB, thread contexts, ABI, trampoline, oracle. **Loading a
PE32 image is in neither**, and it is not free work that falls out of the two.

- [x] **X6. PE32 loading, as its own item, because it is not Stage 5 with a different constant.**

  **Landed.** `PeProcess::from_bytes` no longer refuses a PE32 image; it builds a 32-bit process
  whose every band comes from `AddressSpaceLayout::for_architecture(X86)`. The deliverable is a
  comparison and not a feature:

  > 60,829,696 bytes of 41 32-bit images (41 of them relocated, 1,084,349 `HIGHLOW` sites)
  > matched a real Windows mapping through `PeProcess`. 0 pages left unmapped inside a section;
  > 76 pages past what the file backs, asserted zero on our side and reserved on the host's;
  > `edgehtml.dll` and `mshtml.dll` refused because the host's own choice of base covers a
  > synthetic band.

  — `rdex/tests/pe_process_host_oracle.rs`, over the same
  `remu64-coverage/samples/deep32.list` the coverage sweep uses, read from that file rather than
  copied into the test.

  **What the cell may claim, exactly.** The PE32 loader's **bytes and relocations are
  hardware-checked**; its **page rights are not**. `DONT_RESOLVE_DLL_REFERENCES` refuses a 32-bit
  image from a 64-bit process with `ERROR_BAD_EXE_FORMAT` (193), so the only reference that carries
  page rights will not take one — the same structural break 6.7 records for the 32-bit ABI,
  arriving in the loader instead. `LOAD_LIBRARY_AS_IMAGE_RESOURCE` *does* map such an image,
  relocated (`0x10000000` to `0x0012_0000`–`0x77ac_0000` across the sample, deltas that move all
  four bytes of every `HIGHLOW`), which is the half that transfers and the half that ran. Both
  halves are assertions, so the day either changes it arrives as a red test rather than as a stale
  sentence here.

  Where each bullet ended up:
  - **The optional header is a different structure.** *Done, by 5.2.* `PeImage::load_inner`
    dispatches on the magic into `load_typed::<ImageNtHeaders32|64>` and stores flat fields —
    `image_base_field` is `(+28, 4)` at PE32 and `(+24, 8)` at PE32+, and the mapped header's
    `ImageBase` is compared against the host's at both widths.
  - **The import tables are 4 bytes wide, and the ordinal flag is bit 31.** *Done, walk and
    store.* `ThunkWidth` dispatches `object`'s generic `ImportThunkList::next::<Pe>` and sizes the
    IAT store. 15,154 real 32-bit imports (255 of them by ordinal) from 42 sample modules are read
    and checked against each linker's own `IMAGE_DIRECTORY_ENTRY_IAT`: 4-byte aligned, distinct,
    and the slots plus one terminator per descriptor account for the declared directory to within
    16 bytes of padding. An 8-byte walk accounts for about half, which is what that check is
    keyed on.
  - **Every trampoline address must fit in 32 bits.** *Done.* The placement now comes from the
    layout for the image's own architecture — the 32-bit trampoline band is `0x7040_0000` with its
    extent derived from the slot count — so it fits by construction. `ThunkWidth::encode`'s
    refusal stays as the backstop.
  - **The relocation type is `HIGHLOW`, not `DIR64`.** *Done by 5.3, confirmed rather than
    re-implemented.* Every applicable relocation across the 41 compared images is asserted to be
    `HIGHLOW`, and `rewrite_mapped_image_base` refuses a PE32 image asked for a base above 4 GiB
    rather than truncating the field a guest reads to find itself.
  - **`LoadLibraryExW` cannot be the oracle.** *Settled by execution, and split* — see the two
    paragraphs above.
  - **The TLS directory and load-config are 32-bit structures.** *Done for TLS.*
    `PeImage::tls_directory` reads `IMAGE_TLS_DIRECTORY` at the image's own width — 24 bytes
    against 40 — and exposes the callback array without running it, which is what Stage 5's
    non-goal promised and what nothing in the tree actually did before. 19 real 32-bit system DLLs
    carry one; **all 19** give a different `AddressOfCallBacks` when the same bytes are read at the
    PE32+ layout, so the width is load-bearing rather than decorative. **The load config is parsed
    nowhere, at any width**, and nothing claims otherwise: its one reader is the `/GS`-cookie
    exclusion in the x64 oracle, which asserts `is_64_bit()` before using PE32+ offsets.

  **Two things this deliberately does not do.** It does not **run** a 32-bit function — that is
  Stage 6.5-6.7's ABI work, and `bind_pe_imports` now refuses a cross-width bind naming both sides
  rather than refusing PE32 by machine. And it does not let a 32-bit image be mapped on top of the
  layout's own synthetic bands: `PeProcess` refuses that placement naming the overlap, which is why
  2 of the 43 sample modules are compared as refusals. A real 32-bit guest image is based at
  `0x0040_0000` or `0x1000_0000`, which is why the bands are at `0x70xx_0000`; only the WoW64
  image-resource loader's choice of base collides with them.

- [x] **X7. A WoW64 dump is not simply an x86 dump.** Done, and the premise was **falsified by the
  fixture it asked for**. Two dumps of the same real 32-bit process were taken on this host
  (`rdex/tests/wow64_host_oracle.rs` builds an `i686-pc-windows-msvc` child and dumps it with both
  writers), and neither carries `PROCESSOR_ARCHITECTURE_IA32_ON_WIN64`:

  | writer | `processor_architecture` | thread contexts | module list |
  | --- | --- | --- | --- |
  | 64-bit `dbghelp` | `AMD64` (9) | `CONTEXT_AMD64` | **both worlds**, image and `ntdll` listed twice |
  | 32-bit `dbghelp` | `INTEL` (0) | `CONTEXT_X86` | SysWOW64 only, paths *redirected* to read `System32` |

  So which view a dump holds is a fact about the **writer**, not about the process, and Stage 6.1's
  honest read of the system-info stream is necessary and not sufficient in exactly the way this
  item said — for a different reason than it gave. A 64-bit-written dump contains **no 32-bit
  register state at all**: its contexts are the 64-bit frame inside `wow64cpu.dll`, and the TEB it
  records per thread is the 64-bit one (both TEBs are below 4 GiB, so "is it above 4 GiB" is the
  obvious-looking test and is wrong).

  **Decided in writing:** `rdex` presents the 32-bit view. `MinidumpLoader` reads a `Wow64View`
  from the module list at load and refuses `NativeOfWow64` by name — naming `wow64cpu.dll`, the
  doubled image, the missing 32-bit contexts and the fix. `MinidumpLoader::load_native_view_of_wow64`
  is the opt-in for reading those bytes as the x86-64 process they literally describe, and is a
  separate function rather than a flag so the choice appears at the call site.

- [x] **X8. The synthetic PEB (Stage 7A.3) is a dependency of Phase 2, not a Stage 7 nicety, and
  the ordering currently says otherwise.**

  **Landed.** `rdex/src/peb.rs` builds the PEB, `AddressSpaceLayout::peb()` places it at the
  guest's own width, and `ExecutionHooks::on_mem_read` refuses a read of a field it does not
  model, naming the field. The field set was **measured**, not listed:
  `cargo run --release -p remu64-coverage -- --peb` sweeps the same 101-binary sample and ranks
  every offset shipped code dereferences off `gs:[0x60]` / `fs:[0x30]`. 40 of 58 x64 binaries and
  30 of 43 x86 ones reach the PEB at all. Eight fields are modelled with a stated reason
  (`ProcessHeap`, `ImageBaseAddress`, `BeingDebugged`, `NtGlobalFlag`, `BitField`,
  `NumberOfProcessors`, `InheritedAddressSpace`, `ReadImageFileExecOptions`); `Ldr` and
  `ProcessParameters` rank high and are **refused on purpose** — a one-module loader list with no
  `ntdll` is a path no real process takes, and there is no command line, environment or cwd
  behind `ProcessParameters`. `BeingDebugged` and `NtGlobalFlag` are both zero and the argument
  for that is in the code, because what they say is a decision about what remu64 pretends to be.

  The deliverable is `rdex/tests/peb_cross_format_oracle.rs`: the same fourteen bytes
  (`mov rax, gs:[0x60]; mov rax, [rax+0x10]; ret`) run from a PE fixture — at its preferred base
  *and* relocated — and from a minidump `MiniDumpWriteDump` wrote of the live test process, each
  required to answer its own image base, the dump half against the host's own
  `GetModuleHandleW(NULL)`. The `FS:[0]` sub-case landed with it: `NtTib.ExceptionList` holds
  `0xFFFFFFFF` at 32 bits, which `--peb` measured as touched at 51,514 sites in 42 of the 43
  32-bit sample binaries — more than every PEB field put together. `docs/plans/dual-architecture.md`'s own gap list already
  records "**There is no PEB.** `winapi/` models a TEB and nothing else", and 7A.3 is the item that
  fixes it — but Stage 7 is P4.3 here, three phases after PE loading lands.

  **Why that ordering breaks the Phase 2 deliverable rather than merely delaying a feature.** On
  the dump path the TEB is *real*: `thread_context.rs:236` sets `GS_BASE` to the dump's own TEB
  address, so a guest reading `GS:[0x60]` gets the process's actual PEB pointer and, where the dump
  captured that page, the actual PEB. On the PE path 5.4 gives the process a **synthetic** TEB,
  and there is nothing behind that field. So the *same function* — one that reaches the PEB for the
  image base, the loader list, the process heap, or `BeingDebugged` — runs from a dump and either
  faults or reads invented zeroes from a PE. That is not a missing feature, it is **the two input
  formats disagreeing about the same code**, which is precisely what the 2×2 above exists to
  prevent.

  The item is small and mostly ordering: 7A.3 already depends on Stage 6.3 for the
  architecture-aware offsets (`GS:[0x60]` against `FS:[0x30]`), so it cannot come before 6.3 — but
  it should come **immediately after**, and before Phase 2's deliverable is claimed to run real
  code. Whichever way it is scheduled, the tree must not claim "runs a function out of a PE file"
  and mean "runs a function that never touches the PEB", without saying the second half.

  *(Not in scope here and correctly a non-goal: SEH/VEH dispatch and unwinding, stated in both
  plans. **One x86 sub-case is not covered by that non-goal and should be**: a 32-bit function
  compiled with `__try` writes `FS:[0]` in its **prologue** and restores it in its epilogue, with
  no exception involved — that is ordinary entry and exit, not dispatch. It needs `FS:[0]` to be
  readable and writable and to hold a plausible chain terminator. Fold that into X6/6.2's
  address-space layout rather than leaving it to be discovered by a guest that corrupts its own
  frame.)*

**What this did not change.** The 64-bit path is unaffected. X6 sat behind Stage 5 by
construction, because it is Stage 5's design decisions taken at a second width — and the reason it
was worth writing down before 5.4 was that **"which type is `PeProcess` generic over" is cheap to
decide before it is written and expensive after**. That prediction held: the answer (no type
parameter, a width value at the IAT store) cost one enum, and lifting the refusal afterwards
touched no signature.

- [x] **X10. Done 2026-09-08 (`d206ef7`), and superseded by the handle table it pointed at
  (`999369c`, task 75): the depth ranking's real output was that events/waits, files and
  `CloseHandle`/`NtClose` were 414 entry points behind one missing idea. Measured before writing,
  that reproduced as +421; taken, +333 (17,104 -> 17,437 of 43,371), the 88-point gap being the
  files cluster, refused because a file's contents are not knowable from a dump. Shims 141 -> 165.
  Original item below.** The Windows API shim backlog is ordered by *depth*, and the ordering is now a
  measurement rather than whatever the next example needed.** `rdex` has **141** shims, up
  from 24 when this item was written (the count is printed by
  `cargo test -p rdex --test winapi_test -- --nocapture`'s
  `the_registered_shim_set_is_printed_for_the_coverage_command_line`, so the `--have` list is never
  hand-copied — the first list built by hand *was* wrong, a regex having missed every multi-line
  registration, 69 of 86). **Measured after Tier 0 + Tier 1: 15,862 of 43,371 entry points
  covered, 36.6%, against 28.9% with nothing implemented and 30.7% at 24 shims. After Tier 2 (126
  shims, 122 of them reached): 16,846, 38.8%. After Tier 3 (141 shims, 135 reached): 17,104,
  **39.4%**. The median gap is still 1 at every row**, which is
  the number saying the backlog cannot be finished by one wave.

  **And Tier 2 corrected the method, which matters more than its 2.2 points.** Depth rank is a
  *ceiling*, not a value: thirteen `--imports` runs measured each candidate cluster's **marginal**
  contribution before anything was written, and two clusters that looked strong by rank collapsed —
  `RtlInitUnicodeString` ranks 1,732 by depth and buys **5** entry points, `GetModuleFileNameW` buys
  **9** — because their callers are blocked elsewhere. Rank a cluster, then measure what implementing
  it would actually unlock, and take the second number. The reading that ranks that against the
  ~6,400 distinct functions the sample imports is wrong, and so is the reading that ranks by call
  sites: **rank by how many entry points *reach* a function within three calls.**

  **Tier 3 applied that method to thirty-seven candidate clusters before writing a line, and the
  rejections are the result.** Each row below is its own
  `--imports --have <the 126 + the candidate>` run — nineteen seconds each over the whole sample —
  against a 16,846 baseline. The *depth rank* column is where the cluster's best member sits in the
  depth ranking; the *gain* is what implementing the whole cluster measured.

  | cluster | names | best member's depth rank | **measured gain** | outcome |
  |---|---|---|---|---|
  | x64 unwinder + `_CxxThrowException` | 8 | **12** (`RtlCaptureContext`) | **+795** | refused — a stub is worse than nothing (see below) |
  | events + waits | 13 | 94 (`WaitForSingleObject`) | +226 | deferred — needs the kernel object table |
  | **ETW provider side** | 12 | 55 (`EtwTraceMessage`) | **+199** | **taken** |
  | `GetStringTypeW`/`A` | 2 | 134 | **+153** | refused — a whole-Unicode classification table, not a shim |
  | registry | 15 | 29 (`RegCloseKey`) | +153 | deferred — caller-supplied key/value map, when a target needs it |
  | files | 20 | 83 (`CreateFileW`) | +148 | deferred — object table again |
  | `MultiByteToWideChar` pair + the code-page probes | 6 | 41 | +121 | refused — code-page tables; see `winapi/mod.rs` |
  | `Nt*` information classes | 4 | 109 | +75 | deferred — one enormous switch, honest for two classes |
  | clock/date conversions | 9 | outside the top 160 | +69 | deferred — honest, but 8 per name |
  | **COM task allocator** | 3 | 108 (`CoTaskMemFree`) | **+58** | **taken** |
  | `CloseHandle` + `NtClose` | 2 | **18** | +40 | refused — no object table |
  | the whole remaining CRT tail | 37 | 111 (`wcsncpy_s`) | **+23** | refused — 0.6 entry points per shim |
  | `Rtl*UnicodeString` family | 11 | **26** | **+14** | refused — reproduces Tier 2's finding |
  | `GetModuleFileNameW`/`A` | 2 | 93 | **+11** | refused — reproduces Tier 2's finding |
  | `ApiSetQueryApiSetPresence` | 1 | 45 | +8 | refused — 8 |
  | `RtlInitUnicodeString` **alone** | 1 | **26** | **+4** | Tier 2 measured 5 on its own baseline |
  | `ExitProcess`/`RtlExitUserProcess` | 2 | outside the top 160 | +4 | refused — a run outcome, not a return value |
  | `SetUnhandledExceptionFilter` | 1 | **27** | **+2** | refused — see below |

  Four things in that table are worth more than the 0.6 points the wave bought. **The two Tier 2
  rejections reproduce**, on a different baseline, to within one entry point — `RtlInitUnicodeString`
  4 against 5, the `GetModuleFileName` pair 11 against 9 for the wide form alone — so the method is
  repeatable rather than an anecdote. **`SetUnhandledExceptionFilter` is a new instance of the same
  shape and a sharper one**: it ranks *27th of 11,238* by depth, it is completely honest to implement
  (store the pointer, return the previous one, about fifteen lines), and it buys **2**, because the
  entry points that reach it are blocked on `UnhandledExceptionFilter` as well — a name whose whole
  contract is to *call* the filter, which no shim can do until a handler can re-enter the emulator.
  The pair together measure +162 and the second half cannot be written. **And the largest number in
  the sweep belongs to a refusal**: the unwinder trio plus `_CxxThrowException` measures +795, three
  times the wave's whole gain, and the plan's argument against stubbing it is unaffected by that
  being a large number. A ranking would have said the same thing; what the measurement adds is the
  price of being right.

  **What Tier 3 took, and why those two.** The ETW cluster is the one this file's own
  `winapi/mod.rs` had already deferred **on cost rather than on principle** — "with no session
  enabled the host really does return `ERROR_SUCCESS` and discard every write, so there is a correct
  answer here" — and both halves of the stated cost turned out not to exist. A variadic Win32 entry
  point is `__cdecl`, so `EtwTraceMessage` has no argument count that can be wrong; and an unenabled
  provider **does not read the event-descriptor array either**, so decoding it would have been
  emulating work Windows does not do. The COM task allocator came in beside it because the probe
  that would have blocked it said the opposite of what was expected: on this host
  `HeapSize(GetProcessHeap(), 0, CoTaskMemAlloc(n))` answers `n` for every size and `HeapValidate`
  agrees, so the task allocator **is** the process heap and the three shims are twenty lines over the
  allocator that already exists.

  **Tier 3's own retraction, which is the reason to keep taking these to the host.** The first
  `EtwTraceMessage` had two answers: `ERROR_INVALID_HANDLE` for a zero logger handle and
  `ERROR_WMI_INSTANCE_NOT_FOUND` (4201) for a nonzero one, both measured, and the story — "a stale
  session is a different fact from a malformed handle" — was tidy. The host oracle killed it within
  the hour: with `0x1234_5678` the host answers 6, not 4201. A twenty-four-value sweep says why. A
  `TRACEHANDLE` is a **logger id**, `0x10` answered `ERROR_SUCCESS` because it hit a session actually
  running on the machine, and `2` and `3` answered `ERROR_ACCESS_DENIED`. The host's answer to a
  nonzero handle is a fact about *what is tracing on the host right now*, and reproducing 4201 would
  have been reproducing one bit pattern on one machine on one day — the same shape as the two
  ranking retractions above. The shim answers `ERROR_INVALID_HANDLE` for every handle, which is what
  is true of a machine with no sessions, and the oracle case now compares only the zero handle and
  *asserts that the host disagrees with itself* across the other four.

  **How to re-take every number below, when the sample changes:**
  ```bash
  cargo run --release -p remu64-coverage -- --imports \
      --have <comma-separated list of the shims that exist today>
  ```
  `remu64-coverage/src/imports.rs` is the method, with thirteen unit tests, and its module doc
  carries the same headline numbers as this item so neither can drift alone. `--imports` sweeps the
  same `samples/deep64.list` + `deep32.list` the ISA number is taken over, so the two measurements
  can never disagree about which binaries "the sample" means.

  **The method, so the number can be re-taken rather than re-argued.** Anchored recursive descent,
  X3's technique, seeded from the export directory, the entry point and — on x64 — every `.pdata`
  function start. Two call forms are counted: straight through an IAT slot (`call [rip+d]` /
  `call [abs32]` and their `jmp` tails) **and through the linker's `jmp [__imp_Foo]` thunk**. The
  second is not optional: `rustc_driver.dll` has 219,343 anchored sites of which only 1,493 are the
  direct shape. A third form, `mov reg,[__imp]; call reg`, is not counted and is *bounded* instead
  — 3,160 positions against 674,905 sites, **0.47%**.

  **The method's own error bars, stated the way X3 stated its 23.33%:**
  * **Instruction recall reproduces X3 independently.** Written from scratch, this tool measures
    **23.14%** of 32,559,084 linearly-swept 32-bit instructions as anchored starts, against X3's
    23.33% of 32,278,799. Two implementations, two-tenths of a point apart.
  * **Call-site recall against a credulous byte scan for the same shape: 97.30% on x64** (the
    `.pdata` seeds are the compiler's own map of every function) **and 41.64% on x86** (exports
    only, so every 32-bit count here is a **floor**).
  * **The zero control — X3's ring-0 instructions, in this problem's terms — is a decoy IAT**: the
    same pipeline against every slot address displaced 1 MiB clear of the real table, a set whose
    true count is known to be zero. **0 sites at both widths across all 101 binaries.**
  * **The positive control is its mirror**, functions whose true count cannot be zero: **435 of
    450 (binary, function) pairs** show an anchored call site, and all fifteen misses have **zero**
    byte-scan positions too — they are the uncounted register form, not a missed call form.
  * The call graph the depth walk runs on has **4 dangling edges over 487,397 expanded bodies** —
    one in 120,000, reported by a counter rather than assumed away.

  **Two bugs the method had, both in the *comparison* rather than the subject, both caught by a
  control and both pinned by a test.** They are recorded because that is now the third and fourth
  time in this tree, after AES's raw count and `BOUND`'s linear sweep, and all four produced
  numbers that looked publishable. **(1)** MSVC emits *both* `FF 15 d32` and a redundantly
  REX.W-prefixed `48 FF 15 d32` for the same IAT call, so keying the recall comparison on the
  instruction start rather than the `FF` opcode byte scored 1,551 of `notepad.exe`'s 1,575 real
  sites as unreached — a **1.49%** recall figure that was entirely an artefact, against the true
  97.58%. **(2)** The call graph was seeded from every address the descent queued, which includes
  every *branch* target. On x64 the `.pdata` extents masked it; on x86, where a function's extent
  is "up to the next known function", **every function was truncated at its first branch and its
  own control flow was re-labelled as call edges**. The x86 mean distinct imports within three
  calls read 1.74 and reads **5.67** with the graph seeded from call targets only — while the x64
  mean moved from 7.37 to 7.36, exactly as the diagnosis predicts.

  **The finding that matters most is negative, and it should be said rather than implied: the
  anchoring discount does not reproduce for imports.** `BOUND` kept 253 of 24,210 sites, a 32x
  discount. Here the import-table breadth and the anchored-call breadth agree to about **1.03x**
  (`LeaveCriticalSection` 92 tables / 89 callers), and **10,166 of 11,238 distinct imported names —
  90.5% — really are called from anchored code**. An IAT slot address is a specific pointer and
  data does not accidentally match `FF 15 <that displacement>` the way it matches a one-byte `62`.
  Anchoring is still the right method, because it is what makes the 0-decoy control and the 97.30%
  sayable — but nobody should claim it corrected a ranking here. **What is wrong with the
  denominator is its shape, not its honesty:** of 11,238 names, only **264 are imported by 25 of
  the 101 binaries, 85 by 50, and 7 by 90.**

  **The second measurement, which reframes the whole item.** From each of **43,371** entry points
  (every exported function in the sample, plus each EXE's entry point) the same anchored graph was
  walked to call depth 3:

  ```
  depth      median   p75   p90   p99   mean
  <= 0            0     1     2     8   0.85
  <= 1            1     3     7    19   2.27
  <= 2            1     5    12    35   4.28
  <= 3            2     8    18    57   6.58
  ```

  **The median function reaches two Windows APIs within three calls; 28.9% reach none at all.** The
  shim backlog is bounded per target; what makes it long is the union over many targets, and that
  union is measurable directly — an entry point is *covered* when every import it reaches within
  three calls exists:

  ```
  shim set                     size   covered   median gap
  nothing implemented             0     28.9%            2
  rdex's nineteen, today         19     30.6%            1
  Tier 0 below                   35     31.7%            1
  Tier 0 + Tier 1 below          80     36.9%            1
  Tier 2, as shipped            126     38.8%            1
  Tier 3, as shipped            141     39.4%            1
  top 160 by depth rank         160     47.4%            1
  top 640 by depth rank         640     62.4%            0
  ```

  Three things follow. **The nineteen are a reasonable set, not an optimal one** — they buy 1.7
  points, between the best ten and the best twenty. **The median gap is 1 across almost the whole
  curve**, which is the most actionable number here: the typical uncovered function is uncovered by
  exactly *one* missing API, and which one varies — so marginal shims keep paying, slowly, for a
  long time, and no single wave closes it. And **the curve never closes**: 640 names reach 62.4%,
  because the tail is registry, files, windowing and RPC.

  **Tier 0 — without these nothing runs.** Present: the heap six, `LoadLibraryA`/`W`,
  `GetModuleHandleA`/`W`, `GetProcAddress`, `VirtualProtect`, `NtProtectVirtualMemory`, the TLS
  four, `GetLastError`/`SetLastError`. Missing, in depth order, with `d<=3` / callers:
  `FlsSetValue` 4444/27 and `FlsGetValue` 3638/19, with `FlsAlloc` 59/23 and `FlsFree` 30/22 (FLS
  is TLS plus a callback in a single-fibre emulator, and the TLS half exists);
  `RtlSetLastWin32Error` 3092/12 — `ntdll`'s own `SetLastError`, same TEB field, **1,114 entry
  points reach it at depth 0**, second-highest depth-0 count in the ranking, behind only `SetLastError`, and the highest-value
  single missing name in the tree; `RtlNtStatusToDosError` 2613/36 (a table lookup, no state);
  `FreeLibrary` 1314/80; `LoadLibraryExW` 1176/**84**; `HeapReAlloc` 766/39;
  `GetModuleHandleExW` 406/**71**; `GetModuleHandleExA` 238/32;
  `VirtualAlloc`/`VirtualFree`/`VirtualQuery` 55/41, 204/36, 31/36; `LoadLibraryExA` 48/35;
  `RtlReAllocateHeap` 31/6.

  **On the `…Ex` pairs the plan asked about, decided rather than deferred.**
  `LoadLibraryExW` **is** effectively a wrapper — the flags an emulator can honour are search-path
  flags it has no filesystem for, and the one that matters (`LOAD_LIBRARY_AS_DATAFILE`) hands back
  a resource handle for APIs `rdex` does not have. Ship it as `LoadLibraryW` ignoring flags: it is
  **84 binaries against `LoadLibraryW`'s 29**, so the tree currently implements the rarer one.
  `GetModuleHandleExW` is **not** a wrapper — it returns `BOOL` through an out-parameter, takes a
  reference by default, and `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` makes it a *reverse* lookup
  (which module owns this address?) that the CRT's own startup uses. It needs a handler and a
  module→range map, which `pe_symbolizer.rs` half-has.

  **Tier 1 — reached by ordinary code doing ordinary work. Both clusters confirmed.**
  *Locks*: `LeaveCriticalSection` 89 callers / 11,684 sites, `EnterCriticalSection` 88 / 10,430,
  `DeleteCriticalSection` 82, `InitializeCriticalSection` 60, `InitializeCriticalSectionEx` **60
  callers against 79 tables** — the largest table-vs-callers gap in the top thirty, and a warning
  against ranking it by 79 — `InitializeCriticalSectionAndSpinCount` 43, `TryEnterCriticalSection`
  14, the four `Rtl*CriticalSection` forms 16-20, the SRW exclusive pair 70 and the shared pair 51,
  `InitOnceExecuteOnce` 41, `InitializeSListHead` 58.
  **They must not be no-ops, and the reason is measured, not stylistic.** A guest can read all six
  `RTL_CRITICAL_SECTION` fields (40 bytes x64 / 24 x86), and three specific things break:
  `TryEnterCriticalSection` **returns a value derived from the structure** and 14 binaries call it;
  `InitializeCriticalSectionEx` and `…AndSpinCount` **return `BOOL`** and 43-60 binaries call them,
  so garbage in `EAX` sends a caller down its initialisation-failed path; and
  `DeleteCriticalSection` (82 binaries) is routinely paired with a re-`Initialize`, so a structure
  that is never written leaves whatever the dump had there. **The answer is to maintain the
  structure and never block** — `DebugInfo = NULL`, `LockCount = -1` unheld, `RecursionCount` and
  `OwningThread` maintained across nesting — because a single-threaded emulator can never contend.
  ~80 lines. SRW locks are genuinely trivial: one pointer-sized word, zero means unowned.
  *CRT memory and strings*: `memset` 77 callers / 16,834 sites / d≤3 5,251 (the largest non-Rust
  site count in the sample **and** fifth by depth), `memcpy` 74 / 8,952 / 4,695, `memmove` 63 /
  2,322 / 783, `memcmp` 70 / 1,821 / 679, `memcpy_s` 24 / 2,705, `wcscmp` 27 / 1,126. These are
  what a string-decryption routine calls, which is this project's own example, and they are the
  cheapest correct shims in the ranking — a read/write loop with no state, no handle table and no
  policy. **If one thing in this item becomes code first, it is this cluster, then last-error.**
  *A third cluster the first cut did not name*: identity and feature probes — `GetCurrentProcess`
  88 callers / d≤3 **2,505**, `IsThreadAFiber` **6 callers but d≤3 2,097** (it gates the UCRT's FLS
  path, which is why it ranks with `FlsGetValue`), `IsProcessorFeaturePresent` 56 / **1,902**,
  `GetCurrentThreadId` 86 / 1,103, `IsDebuggerPresent` 75 / 630, `GetCurrentThread` 57 / 576,
  `GetCurrentProcessId` 89 / 483, `GetSystemInfo` 51 / 187. Each is a constant or a PEB/TEB field,
  and the first two are reached by more entry points than `GetProcAddress` is.

  **Tier 2 — whole-program surface, out of scope for "run one function", and what would change
  that.** Registry (`RegCloseKey` 75, `RegOpenKeyExW` 73, `RegQueryValueExW` 66 …), files, the
  `MultiByteToWideChar` pair, `user32`, `rpcrt4`. These are breadth-heavy and depth-light —
  `RegCloseKey` is 75 binaries wide but 1,590 by depth against `GetLastError`'s 7,356 — which is
  exactly the signature of "a whole program needs it, one function does not". **A target that reads
  a config key is not exotic, and the answer when it arrives is three functions backed by a
  caller-supplied key/value map**, the same shape the module-handle table already uses — not a
  registry. Files are the same: `CreateFileW`/`ReadFile`/`CloseHandle` over caller-supplied byte
  slices. The line to hold is that these enter the tree *when a target needs them, backed by data
  the caller provides*, never as speculative emulation.

  **Explicitly refused, with the reason, in this tree's style.**
  * **`QueryPerformanceCounter` (88 callers), `QueryPerformanceFrequency` (42),
    `GetSystemTimeAsFileTime` (88), `GetTickCount` (52), `GetTickCount64` (35) should be
    implemented — from `CpuState::tsc`, never from the host clock.** This is the `RDTSC` question
    in a new place and `remu64/src/cpu.rs` has already answered it: the TSC is *"deliberately a
    counter rather than the host clock. Emulation has to be reproducible to be useful — a trace
    that reads the TSC and branches on it otherwise takes a different path run to run"*, with
    `TSC_TICKS_PER_READ` nonzero so a spin-until-changed terminates and small so a timing check
    infers a plausible delta. The same answer is *more* honest here than the host's, because the
    host's makes a trace irreproducible and hands an anti-analysis check a real wall-clock delta
    measured across an emulator running thousands of times slower than silicon.
  * **The x64 unwinder — `RtlCaptureContext` (d≤3 2,914), `RtlLookupFunctionEntry` (2,902),
    `RtlVirtualUnwind` (2,900), `_CxxThrowException` (1,966), the `UnhandledExceptionFilter` pair
    (1,717 and 1,690) — is refused for now, and the refusal is about cost, not honesty.** They rank
    12-14 and 24-28 by depth because every function with a `__try` or a destructor *leads* there,
    but only on the throwing path. **A stub is worse than nothing**: `RtlVirtualUnwind` returning
    nothing gives a guest an unwind loop that never terminates, and `RtlLookupFunctionEntry`
    returning `NULL` makes it conclude the frame is a leaf and unwind wrong. Unlike `LAR`/`STR`
    there *is* a correct answer — `.pdata`/`.xdata` unwinding against guest memory — and it is a
    coherent project rather than a shim.
  * **`_purecall`/`_o__purecall` (24 and 38 binaries), `__std_terminate` (29),
    `_except_handler4_common` (30): nothing to implement.** Zero anchored call sites; the byte scan
    finds exactly one position per binary and **every one is the `jmp [__imp_…]` thunk shape, never
    a call**. What the image uses is their *address*, in vtable slots and SEH scope tables. The
    tool's "imported by many, called by none" section exists to keep that visible.
  * **The Rust runtime symbols** — 23 of the depth-ranked top 160 — are a property of the *sample*,
    two rustup toolchain DLLs, not of Windows. **They are also this item's live demonstration of
    why raw site count is the wrong ranking**: the top four rows of a 674,905-site census are Rust
    symbols imported by two binaries, above `memset`'s 16,834 across 77. That is the AES story
    reproducing itself, in a table this file warns about two sections earlier. Dropping the five
    toolchain binaries moves the coverage figures by a tenth of a point (28.9% → 29.0%, 30.6% →
    30.6%) and the raw-site ranking entirely.

  **What this measurement cannot support.** The 32-bit half is a floor at 41.64% site recall.
  Vtable and callback dispatch is not counted *and not bounded*, so a COM-heavy target reaches more
  than this says. An **outlined cold block** — MSVC moves them to the end of `.text` with their own
  `.pdata` entry — leaves its parent's extent, so an import reached only through a cold path is
  charged one depth level too deep; the error is conservative and in one direction. Depth is
  measured from *exported* functions, which skew toward small public wrappers — trust the tail for
  an adversarially chosen target, not the median.
  And **the real `rdex` workload was not walked**: `StringEncryptionFun_x64.dmp` is not in the tree
  and not on the host, so 43,371 shipped functions stand in for it. Re-run `--imports` against a
  loadable dump when one exists; the entry-point set is the only thing that has to change.

## A hand-written test that pins the wrong answer, and how many there are

**Measured, not suspected.** The BMI wave fixed four flag rules in the engine, and **three of the
four had a hand-written test asserting the wrong rule**: `blsmsk_test.rs` and `blsr_test.rs` both
agreed with an inverted `CF`, and `bzhi_test.rs` asserted "CF should be cleared" in three tests
whose indices were 32, 64 and 100 — the exact inputs where the architecture sets it. Five stale
assertions in three files, in a corner where only four rules were examined.

`BLSI` is why it survived so long: it is the one member of the family whose `CF` rule is the
*opposite* of its siblings', and remu64 had that one right. A reader checking the roster saw a
consistent set of tests and one correct instruction, and had no reason to look further.

**This is the fifth kind of blind spot this tree has found, and the most dangerous.** An absent
test leaves a gap somebody can measure — `census.rs` exists to count exactly those. A test that
pins the wrong answer makes the gap *invisible*, and worse, makes fixing the bug look like breaking
a test. The known instance recorded before this one is `xsave_state_test.rs`, which pins the wrong
answer for the unmasked reserved control and status word bits; that one has been carried as a
deferred defect for several branches on the grounds that fixing the masking means changing the
test, which is precisely the trap.

**And it has now been sampled, so the size is known rather than feared.** The review of the BMI
batch cross-referenced every non-differential test file that asserts an RFLAGS or FPU-status bit
against the gap list *as it stood then* — 301 rows; the `CODE64` half of it is now empty and the
`CODE32` half is 1,838, so a re-run of this exercise starts from a different and much more
32-bit-shaped list — kept the ones whose instruction has a subtle rule the oracle cannot
have settled, and checked each against the SDM by hand. It sampled `LZCNT`/`TZCNT` (all eleven
CF/ZF assertions), the `BT` family's memory bit-base addressing including the negative-offset case,
`CMPXCHG8B`/`CMPXCHG16B`'s which-side-loads-on-failure, `LAHF`'s hardwired bit 1, `ARPL`'s
ZF-means-*changed* rule, `FNINIT`/`FDECSTP`/`FINCSTP`, `RETF`, and `DIV`/`IDIV` — where
`mul_div_test.rs` asserts **no** flags at all, which is the right call because the SDM leaves all
six undefined. **All correct.**

It found exactly **one** more, and it is the same shape as the BMI four:

- [x] **`FNCLEX` did not clear the busy bit — found, fixed.** The SDM's operation is
  `FPUStatusWord[0:7] <- 0` **and** `FPUStatusWord[15] <- 0`: nine bits, not eight. remu64 masked
  `0x00FF`, `x87_state_test.rs` set the word to `0xFFFF` and asserted `0xFF00` where the
  architecture answers `0x7F00`, and the implementation's own doc comment said "bits 0-7" — so the
  engine, the test and the comment were consistent with each other and with nothing else. Reachable
  rather than theoretical: `FXRSTOR`/`FRSTOR` load bit 15 straight from the image and `FNSTSW`/
  `FXSAVE` hand it back. The oracle excludes `FNCLEX` deliberately, which is why it survived.

So the answer to "how many are there" is: **rare, not endemic** — roughly one in ten of the files
worth suspecting, and both known clusters are in corners the oracle cannot reach by construction.
That makes the item below smaller than it looked, and it also makes its method the valuable part.

- [x] **P1.15 — done 2026-09-07 (`2addef2`), and it produced the number this item was really
  about.** Of the **251 named exemptions** — the rows where the census argues in writing that no
  oracle case can ever be written, so a hand-written test is the only thing that could check them
  — **46 had no check of any kind, 24 of them `CODE64`. All 46 are now checked and `CODE64` is at
  zero under a zero-cap.** Across the wider population of 2,324 rows the oracle does not cover as
  a case's own subject, 2,002 were run by no hand-written test at all; 1,973 now, under a ceiling
  printed on every run. The mechanism is `remu64/src/insn_census.rs` recording every dispatch at
  the engine's one choke point, plus a `census.rs` section that re-runs the 106 sibling test
  binaries — with four argued out as "not a check", measured rather than assumed. 29 rules that
  nothing observed are pinned from the SDM, and **all 29 passed first run**: the exposure here was
  unobserved correctness, not latent wrongness. All eight exemption arguments were re-tested for
  current truth and all eight stand. *(Original text follows.)*
  **Audit the hand-written tests that assert a flag rule the oracle does not cover.**
  The differential oracle is the reference, so any rule it checks is safe by construction. The
  exposure is exactly the set of hand-written assertions about instructions or corners the oracle
  does **not** reach — and that set is enumerable now that `census.rs` prints the uncovered rows.
  Take each, state the SDM's rule in writing, and compare. Expect a non-trivial hit rate: the one
  corner anybody has looked at came in at three of four.

  Two rules for whoever takes it. **Do not fix an assertion by reading the code it tests** — that
  is how three of these were written in the first place. Read the SDM, or better, write a
  differential case and let the hardware answer. And **where a case can be written, write it
  instead of correcting the assertion**: a hand-written pin is a last resort for what the oracle
  cannot reach, not a substitute for asking.

  **One instance has already arrived on its own, and it is worth reading as a worked example.**
  The XSAVE wave (the *other* P1.15, in the queue at row 4a) wrote oracle cases for a family
  that had only hand-written tests, and one of those tests turned out to assert the opposite of
  what the hardware does: `xsave_state_test.rs`'s
  `component_two_and_the_legacy_region_do_not_write_over_each_other` held that a component-2
  request writes no part of the legacy region, and it writes MXCSR and MXCSR_MASK. The
  correction went the way the two rules above ask — the differential case
  (`differential/xsave.rs`'s `xsave64 rfbm=4`) answered first and the assertion followed — and
  what the hand-written test kept afterwards is the part the oracle cannot show: the
  side-by-side contrast with `XSAVEC`, which does not write those eight bytes for the same
  request mask. That is the shape this item should expect: not "delete the assertion", but
  "let hardware decide it, and keep whatever the round trip cannot see".

## The queue, in execution order

The items above are grouped by *kind* — phases, the 32-bit axis, the 2×2. That is the right way to
argue about them and the wrong way to work through them, because the dependencies run across the
groups rather than down them. This is the order the work is actually dispatched in, and the reason
each item sits where it does. **It is derived from the items above, not a second list of them**: if
the two disagree, the items are right and this is stale.

| # | item | why here |
| --- | --- | --- |
| 1 | **X1** Mode32 coverage as a derived number, then the cases where the modes differ | **done** — `census.rs`, two floors |
| 2 | **P1.12** what "complete" means, as a *mechanism* | **done, and it did what it was moved up to do** — it found the rest of Phase 1 instead of assuming it. See the measurement below; it changes rows 3 and 4 |
| 2a | **the 233** — close the gap list the census produced, broadest batch first | **done. The CODE64 gap list was emptied**: 2271 covered / 0 uncovered / 131 exempt, every `Executes` row at that bitness accounted for. Six waves, cut from the measurement rather than from a roster nobody re-read. Ten engine bugs and one unimplemented instruction found on the way. The 1,838 remaining CODE32 rows are row 3's problem, not this one's — see below. **It did not stay empty**: row 4's P1.14 set `CPUID.(01H):ECX` bit 26 and brought seven uncovered XSAVE-family rows in with it (CODE32: 1,838 → 1,842), which is the measurement working rather than this row coming undone. **Row 4a then emptied it again — 2,277 / 0 / 132 — so the sequence is: emptied, re-opened by a deliberate CPUID decision, emptied again with the family covered.** |
| 3 | **X2, X3, P1.13, P5.5/X5, and the CODE32 rule** — the decisions wave | **done.** Five "decide in writing" items, answered by measurement rather than by argument, and one of the measurements changed the shape of the other four. **X3 first, because it was load-bearing:** `BOUND`/`LES`/`LDS` are data, and so is essentially all of the rest of the 32-bit tail — 99.3% of its sites are bytes an anchored decode never touches, 23.33% of all linearly-swept 32-bit instructions are starts under an export-anchored decode against 0.73% of the tail's 53,642 sites, a ~32x over-count, with the mechanism being jump tables inside `.text` rather than a desynchronised decoder. That discount then decided two more items by removing their premise: **X2**'s five descriptor queries drop from 605 sites in 13-16 of 43 binaries to **one** anchored site, and **P1.13**'s MMX from 6,856 to **one**, 91% of it a single blob in `WindowsCodecs.dll` at up to 61% MMX-per-page. Both are therefore refused/documented rather than built, and the refusals stay in the fall-through arm — an explicit refusing arm would classify as `Executes` and make the tree look *more* covered. **P5.5/X5** documents `Mode16` as flat-model-only, on the fact `dual-architecture.md` 4B.8 had already diagnosed and this item did not carry: loading a segment register writes the selector and not the base, so `DS:[BX]` resolves to `BX`. 4B.8 is closed with it. **X9** is designed and costed rather than implemented (implemented in row 3b, closed 2026-09-17): the twin relation is string equality on the same `Code` (2,101 of 2,257 rows), mode-independence is a mode-equivalence probe rather than an assertion, `EngineMode` is read in exactly three places in the engine (only two of them live), and the residue is **110 rows with no twin at all — precisely X1's categories — plus ten that touch the stack**, so 120 to 275 depending on whether a scaffolding-only twin counts. One wave, not four. Every limitation is now stated where a user of the crate meets it (`remu64/src/lib.rs`, `cpu.rs`, `engine.rs`) rather than only here |
| 3b | **X9 implemented** — the twin-coverage classification plus its own floor, and the real cases for the residue | **added 2026-09-05: this row was missing.** Row 3 closed X9's *design*; nothing in the queue then dispatched the wave that builds it, so the largest open correctness number in the tree (1,838 uncovered `CODE32` rows) had no position in the execution order. One wave — the mode-equivalence probe, the census classification with a separate floor, and 120–275 real cases depending on how a scaffolding-only twin is judged. **Done 2026-09-17** — see X9 above (residue 0; `differential/mode32_residue.rs`, `mode_probe.rs`, the twin-covered floor in `census.rs`) |
| 4 | **P1.14** `XSAVE`/`XRSTOR` | **done.** Component 2 implemented rather than refused, leaf `0x0D` answered from the same constants the handlers write with, `CPUID.(01H):ECX` bit 26 set, and eleven encodings entered the claimed set as `Executes`. `docs/ROADMAP.md` 3C.8 went with it: both max-leaf ceilings came down to the highest leaf that answers. Four facts were settled by executing on this host — component 2's offset and size, and which header bytes `XSAVE` and `XSAVEC` actually write, which found a live bug (`XSAVEC64` was zeroing 48 reserved bytes no such instruction touches) |
| 4a | **P1.15** the XSAVE family's oracle cases | **done. The CODE64 gap list is empty again: 2,277 covered / 0 uncovered / 132 exempt of 2,409.** Six rows covered by `differential/xsave.rs` — sixteen cases over four tests, on `the_legacy_save_area`'s shape one layout wider — and `XGETBV` exempt in the same file, which is what kept the two halves distinct. The erasure was **bisected to one field**: with nothing erased, `FIP[31:0]` at +8 is the only byte range in either 832-byte image that differs, so FOP, `FIP[63:32]`, FDP, FDS, the 416..512 tail, the whole header and all of component 2 are compared. **Three live engine bugs**, all about MXCSR not being a state component: `XSAVE` writes it when *either* vector component is requested (remu64 wrote it for component 1 only); `XSAVEC` does **not** share that rule and writes it only for component 1 (remu64 had made them share); and `XRSTOR` of a standard-format image loads it from the bytes even when `XSTATE_BV[1]` is clear, where remu64 installed the initial `0x1F80`. A fourth defect surfaced as a crash before it could be a divergence — `XRSTOR` `#GP`s on a reserved-bit MXCSR whenever either vector component is asked for, which killed the stub over an image whose +24 was still scratch noise. One hand-written assertion was **falsified by silicon and corrected**: `xsave_state_test.rs`'s "component 2 must not touch the legacy region", which is exactly the shape P1.15's second item (the hand-written-assertion audit, further up this file) predicts |
| 5 | — | **Phase 1 complete (2026-09-06).** CODE64: 2,283 covered / 0 uncovered / 126 argued exemptions of 2,409. The closing audit found `LEAVE`'s two widths under a green oracle case, 512 bits of memory past the EVEX guard, twenty EVEX shifts that could not read memory, and an x87 stack that was `f64` where the hardware's is 80-bit — the one-ulp figure at the power-up control word is now **zero**. Two caveats the claim carries honestly: hardware on the *memory* operand shape is still about 120 of 3,009 rows (the rest rest on a weaker same-answer instrument), and remu64 does not raise the alignment `#GP`, which only became testable when the fault net landed |
| 6 | **Stage 5 wave A** — 5.1 trampoline sizing, 5.2 PE parse + section mapping, 5.3 relocations | **the dependency question is smaller than this row assumed, and it was checked rather than assumed.** `remu64-coverage/src/pe.rs` is already a hand-rolled PE reader that resolves sections, the image base and the data directories, **and it already handles PE32 and PE32+ at their differing offsets** (`0x10b`: base at opt+28, directories at opt+96; `0x20b`: opt+24 and opt+112), with a unit test for each. **X10 extended it further (2026-09-06)**: the entry point, all sixteen data directories rather than only the exception directory, and `is_exec_rva`/`max_rva`/`cstr_at_rva`; and `remu64-coverage/src/imports.rs` now parses the **import, delay-load and export directories** at both widths, with tests. So more of Stage 5's parsing surface than this row assumed is written and tested already — what is still genuinely new is relocations and mapping into a live address space. Its doc comment argues *against* `object`/`goblin` on the grounds that a coverage number must not be blamable on a third parser's opinion about a malformed image. So the choice is three ways, not two — adopt `object`, extend this parser, or a third crate — and the argument does **not** transfer unexamined, because it was made for a read-only corpus sweep and Stage 5 needs relocations, imports and mapping into a live address space, which is the real new surface |
| 7 | **the X6 genericity decision**, taken *before* 5.4 is written | one design question, cheap now and expensive later: what type is `PeProcess` generic over, given PE32's different optional header. **Partly pre-answered by row 6's finding**: `pe.rs` handles the two magics by resolving both layouts into one flat struct with a `bitness` field, rather than by a generic. That is one of the two candidate answers, already written and already tested in this tree — so X6 is now "is the flat-struct-plus-bitness shape enough once relocations, imports and a TEB are involved, or does `PeProcess` need the type parameter", which is a sharper question than the row was carrying |
| 8 | **Stage 5 wave B** — 5.4 `PeProcess`, 5.5 import binding | **done (`ba2744b`).** X6's genericity question answered by *refusing* the type parameter: the width is a value (`ThunkWidth`) at the one instruction where it is load-bearing, the IAT store, where `encode` refuses an address that does not fit. A parameter on `PeProcess` would not have reached that store. End to end: a hand-built PE loaded at a base it did not ask for, imports bound, a function called, returning `GetCurrentThreadId()` through a bound slot in a read-only `.rdata` **plus** a DIR64-relocated global |
| 8a | **X10's Tier 0 + Tier 1 shims**, in depth order | **added 2026-09-06. The measurement is done; the wave that acts on it is this row.** `cargo run -p remu64-coverage -- --imports` ranks by how many entry points *reach* a function within three calls, not by import-table entries and never by raw sites. Today's nineteen shims cover **30.6%** of 43,371 shipped entry points against a **28.9%** floor with nothing implemented; the Tier 0 + Tier 1 eighty reach **36.9%**, and across almost the whole curve the median uncovered function is short by exactly *one* API. **Order within the row: the CRT memory cluster (`memset`/`memcpy`/`memcmp`/`memmove` — cheapest correct shims in the ranking and what this project's own example calls), then `RtlSetLastWin32Error` and `RtlNtStatusToDosError`, then the critical-section/SRW cluster *maintaining the structure rather than as no-ops*, then FLS, then `LoadLibraryExW`/`GetModuleHandleExW`.** It does not block Stage 5 and is not blocked by it: the same shims serve the dump path today. What it *does* interact with is 5.5 — an import-binding design that assumes every named import gets a handler will be wrong for the 63% tail, and the honest shape is the one `winapi/mod.rs` already has: an unimplemented import halts by name |
| 9 | **Stage 5 wave C** — 5.6 the PE-load oracle, plus the `LOAD_LIBRARY_AS_IMAGE_RESOURCE` experiment X6 needs | **done (`8fe78b0`).** 6,176,768 bytes and 1,508 page rights against a real executable Windows load. The IAT is *not* excluded but compared and then measured, because the reference leaves it unbound. Two exclusions, each bisected: the /GS cookie, and `.didat`'s page rights — the only disagreement across 30 DLLs and 220 sections. **The experiment's answer is split**: `LOAD_LIBRARY_AS_IMAGE_RESOURCE` maps a 32-bit image relocated, so the byte half transfers; `DONT_RESOLVE_DLL_REFERENCES` refuses one, so page rights do not |
| 10 | — | **Phase 2 complete**: `rdex` runs a function out of a 64-bit PE. **Read row 13 before quoting that sentence**: until X8 landed it meant "a function that never touches the PEB", and the second half was the whole of X8's argument for moving the item forward |
| 11 | **Stage 6.1 + 6.2** architecture as a fact, `AddressSpaceLayout` | **done (`4b585d9`).** `MinidumpLoader::get_architecture` had returned `X64` unconditionally; an absent system-info stream is now a refusal rather than a default. `address_space.rs` asserts its invariants over `bands()`, so a sixth band is covered by construction, and the trampoline extent is *derived* from the slot count so growing it cannot push an address over `0xFFFF_FFFF`. **An ordering constraint left at the site**: `apply_thread_context` is a second place deciding which segment holds the TEB, and row 12's commit must add its branch in the same commit or a 32-bit context silently moves the TEB from FS to GS |
| 12 | **Stage 6.3 + 6.4 + X7** TEB layout, 32-bit thread contexts, the WoW64 dump | where the crate's silent wrongness is concentrated; X7 rides with 6.3 because it is the same failure one layer out |
| 13 | **X8 / 7A.3** the synthetic PEB | **done.** `rdex/src/peb.rs`, the band from `AddressSpaceLayout::peb()`, and a refusal in `on_mem_read` for every field not modelled. The field set is a **measurement** — `remu64-coverage --peb` over the same 101-binary sample — not a transcription: eight modelled with reasons, `Ldr` and `ProcessParameters` refused on purpose despite ranking high. `rdex/tests/peb_cross_format_oracle.rs` runs the same fourteen bytes from a PE and from a `MiniDumpWriteDump` dump of the live test process and requires each to answer its own image base. The `FS:[0]` sub-case landed with it. **Written against a tree without 6.3's `TebLayout`**, so `crate::peb::teb_link` is the seam to fold into it at merge — the doc on `TebLink` says how, and a test reading the deleted `winapi::TEB_PEB_OFFSET` makes the merge loud |
| 14 | **X6** PE32 loading | **done.** The refusal in `PeProcess::from_bytes` is lifted and every band a 32-bit process uses comes from `AddressSpaceLayout::for_architecture(X86)`; the TLS directory is parsed at the image's own width and its callbacks exposed without being run. The deliverable is the comparison, not the lift: **60,829,696 bytes of 41 SysWOW64 images, all relocated, 1,084,349 `HIGHLOW` sites**, matched against `LOAD_LIBRARY_AS_IMAGE_RESOURCE` through `PeProcess`, over `deep32.list` read from the file that defines it. Plus 15,154 real 32-bit imports checked against their own linkers' `IMAGE_DIRECTORY_ENTRY_IAT`, and 19 real TLS directories that all read differently at the wrong width. **Page rights are not hardware-checked at 32 bits and the claim table says so** — `DONT_RESOLVE_DLL_REFERENCES` refuses a 32-bit image, asserted rather than described. Loading only: **running** a 32-bit function is row 15's |
| 15 | **Stage 6.5 + 6.6** the 32-bit ABI, outbound and inbound | **done 2026-09-06.** 6.5 is `rdex/src/win32_call.rs`, a *sibling* of `setup_fastcall` rather than a generalisation of it, and `execute_win32_function` enforces `esp_after == entry_esp + 4 + expected_callee_pop` on every 32-bit call — the free independent check Win64 cannot offer, made the path's own gate rather than a test's option. 6.6 makes the argument count a **required parameter of `register`**: all four of `service_trampoline`'s width decisions now come from the architecture, and the callee's arguments are popped. **One plan claim was falsified by the oracle**: the hidden return pointer is the first stack slot in *all four* conventions, not a different place in each — `rustc` and `cl.exe` 14.52 agree |
| 16 | **Stage 6.7** the 32-bit ABI oracle | ~~blocked on a decision only the user can take: it needs `rustup target add i686-pc-windows-msvc`, which mutates the toolchain~~ — **falsified 2026-09-05: nothing blocks it.** `i686-pc-windows-msvc` is already installed for the pinned 1.98.0 toolchain and links and runs a 32-bit exe (PE machine `0x14c`); this row and the "Build targets" section at the top of this file had disagreed for some time and the section was the right one. ~~The item is unwritten, not blocked.~~ **Written 2026-09-06** — `rdex/tests/win32_abi_oracle.rs`, no child process and no IPC: nine compiler-emitted callees lifted with `PeImage` and run twice, once under `remu64` in `Mode32` and once on this CPU through the Mode32 excursion, plus all 126 registrations checked against the SDK's `_Name@N` decoration (92 `__stdcall` counts and 34 `__cdecl`, against 1,390 import libraries, 0 unresolved). **The 32-bit ABI is hardware-verified**, and the tree no longer says otherwise |
| 17 | **Task 62** the join: run a 32-bit function out of a PE **and** out of a dump | **done.** `rdex/tests/win32_join_oracle.rs` plus `rdex/tests/win32_fixture/join32.rs`. One 32-bit fixture, run three ways: natively as a real WoW64 process (the reference — it prints its own answers, nothing is written down in the test), out of the PE through `PeProcess`, and out of a **full-memory** dump of that same process through `MinidumpLoader`. Seven agreeing comparisons, each naming its seam, with a floor under the count, a floor under the seam set, and a **zero cap on the could-not-run bucket**. Six mutations measured, one of them — the `FS` base taken from the layout band instead of `get_teb_address` — caught by **nothing else in the tree**. The reference could not be the ABI oracle's compatibility-mode excursion: measured here, a native x64 thread's `KGDT64_R3_CMTEB` (`0x53`) does not describe a readable 32-bit TEB, and `mov eax, fs:[0x18]` inside the excursion access-violates |
| 17b | — | **all four cells of the 2×2 load and run**, at the oracle strength each has earned |
| 18 | **P5.6** the publish/pin decision, **P5.2** `#![warn(missing_docs)]`, **P5.4** the TUI, **P4.1/P4.2** the decode cache and `convert_register` | product and performance work, none of it blocking a correctness claim. **P4.0, P4.1 and P4.2 are all done** (`a3c044e` and the decode cache on 2026-09-11, the register table on 2026-09-12): together they took `hot_loop` from 124.88 to 43.71 ns per instruction, 2.86x. P4.1 is a correctness change as much as a performance one — see its row above for why validation replaced invalidation — and P4.2's row records that the line the plan told it to move was not a line it touches. Nothing in P4 is left here |

### What P1.12 measured, and why it changes the two rows after it

Over `isa_surface.expected`'s claimed set:

| | CODE64 | CODE32 |
| --- | --- | --- |
| `Executes` rows | 2402 → **2409** | 2257 → **2261** |
| oracle-covered | **2271** | **290** |
| **not covered** | 0 → **7** | 1838 → **1842** |
| named exemption | 131 | 129 |
| covered but not `Executes` | **0** | **0** |

The second number in each moved column is P1.14's, and it is the honest cost of setting
`CPUID.(01H):ECX` bit 26: the XSAVE family entered the claimed set as eleven `Executes` rows with
no oracle case behind any of them. **The `CODE64` gap list was empty for one phase and is now seven
rows** — `Xsave_mem`, `Xsave64_mem`, `Xsavec_mem`, `Xsavec64_mem`, `Xrstor_mem`, `Xrstor64_mem` and
`Xgetbv`. The alternative was a clear bit over four instructions that dispatch, which is the
dishonesty the bit exists to prevent. What a case would have to erase, and why that is costed work
rather than an impossibility, is written at `execute_xsave` in
`remu64/src/engine/instructions/system.rs`; `XGETBV` alone is genuinely uncomparable, since the
host's `XCR0` is its OS's and remu64's is an invented constant.

**These numbers were 541 and 609 for one commit, and the correction is the more
useful half of this item.** The largest exemption removed 500 EVEX rows on a reason that described
a *different* set: it spoke of masks, broadcasts and absent ZMM state, but P1.6's guard had already
refused every such encoding — those are 668 separate `RefusedByGuard` rows that were never in the
gap list, and the exemption's own worked example is one of them. Not one of the 500 it removed
names a ZMM operand. They are the plain EVEX.128/256 forms `engine/evex.rs` argues are bit-for-bit
the VEX computation, they are writable on this host, and a case for one would be expected to
*pass*. The ceiling then pinned that shut, so restoring them would have read as a regression. Eight
DIV/IDIV rows moved out for a related reason — "cannot write a case" was really "did not", since
the harness already constrains inputs after the draw. **An exemption channel is only as honest as
its reasons, and a reason nobody re-reads against the rows it captures is the same defect as a
hand-written list beside a generated artefact.**

The last row is the one to read first: two independent measurements — the expectation file and the
oracle's own record of what it ran — **do not disagree about a single encoding**.

**The uncovered rows are not what the plan assumed, and that is the finding.** The largest block is not an
exotic family; it is the **integer core in its alternate operand forms**: 122 ALU
other-direction/immediate/accumulator encodings, 51 shift-and-rotate count forms, 39 `CMOVcc`, 28
in the MOV family, 26 VEX BMI. `Add_rm8_r8` is covered; `Add_r8_rm8`, `Add_rm8_imm8` and
`Add_AL_imm8` are not. What is untested in those rows is **operand decode and write-back**, not
arithmetic — the handler behind them is shared with a covered sibling. So the remaining Phase 1
work is **wider and shallower than the queue assumed**: 215 of them fall into four bulk batches of
alternate encodings, which is a different kind of task from the family-at-a-time waves that got the
tree this far, and should be scoped as batches rather than as families.

Two cautions on reading the list. **41 rows are alias noise** a planner should discount — the 24
fence rows are `LFENCE`/`MFENCE`/`SFENCE` plus seven ModRM aliases each, 12 are the `/6` alias of
`SHL`, 5 are `Prefetchreserved3..7`. And **a set of rows are architecturally distinct rather than
operand forms**, and must not be batched with them: `Movsxd_r16_rm16`/`_r32_rm32` do not sign-extend
at all, `Bswap_r16` is undefined per the SDM, `Lea_r16_m`/`_r32_m` truncate the address to the
operand size, and the **12** CODE64 RCL/RCR rows are all `_1` and `_imm8` count sources, where the
`D0`/`D1` `_1` forms *define* `OF` and the `imm8` and `CL` forms leave it undefined for a count
other than 1.

**Both of those numbers were wrong in the revision that introduced them, and the way they were
wrong is the lesson.** "Roughly 45" was written beside its own breakdown, which sums to 41; "the 24
RCL/RCR rows" copied the 24 from the fence sentence four lines above, when the measurement is 12.
Both in-tree copies of the same caution — `census.rs` and `differential/main.rs` — carried the
right numbers all along, because they were taken from the gap list. **A figure typed into a plan
beside a generated artefact goes stale the moment it is typed**, which is the defect this very
paragraph exists to warn a planner about. The RCL/RCR *reason* was wrong too: the modulo-9/17 count
reduction is already hardware-verified, because `cases.rs` covers `rcl`/`rcr` with an unconstrained
`CL` draw.

`VEX_Vmovsd_xmm_xmm_xmm_0F11` was on this list and has been removed: its `0F10` twin **is covered**,
and merges identically, so the merging behaviour already has hardware behind it; and the `0F11`
memory form is a *store*, which zeroes nothing. What that row actually adds is which ModRM field
holds the destination — operand decode, i.e. exactly the bulk category the paragraph was carving
it out of.

A qualifier the census measures rather than assumes: **218 of the 2271 covered CODE64 rows are only
ever executed inside a multi-instruction sequence**, never as a case's own subject. That is real
coverage of the sequence and weak coverage of the encoding, and it is floored separately for
exactly that reason — deleting the only case whose whole blob is `Add_rm8_r8` moved *nothing* until
that third floor existed, because a `setter` in `branches.rs` issues the same instruction as
scaffolding.

**What survives as exempt is now small and argued**: MMX (no MM register file to put an input in),
seven genuinely process-killing faults, and three encodings whose host state remu64 deliberately
does not model. "Exempt" means "an oracle case cannot be *written*", never "this is fine". Two
ceilings guard it, one per bitness — the CODE32 one added because the original guarded only CODE64,
on the side with twice the gaps.

**A limitation recorded rather than fixed, because it is its own task:** the census counts `Code`
variants, not cases. Deleting five of six round constants from `differential/aes.rs` removes ten of
twelve `AESKEYGENASSIST` cases and **no number moves**, because 315 covered rows have two or more
providers. This branch's own lesson — a ratchet only ratchets on the unit it counts — applied one
level short.

**Why P1.12 moved up.** As written it is a definition — "every `Code` in the claimed set
classifies, and every `Executes` is oracle-covered or carries a named in-tree exemption" — and a
definition that only lives in a plan is the thing this project has been burned by seven times. Its
first half is already mechanised: `isa_surface.expected` classifies every `Code` and fails on a
drift. **Its second half is not mechanised at all**, and that half is the one that would answer the
question nobody can answer today: *which of the 2,402 `Executes` rows has an oracle case behind
it?* `Executes` means a handler ran and returned; it is not a correctness claim, and the AES report
said so in as many words. Until something derives that set, "Phase 1 complete" is a judgement call
about a list, and the remaining Phase 1 items are guesses about what is missing rather than
measurements of it. **That was written before `census.rs` existed and is now history: the second
half is mechanised, the derived set is printed every run, and "Phase 1 complete" is a measurement.
This paragraph is kept because the reasoning for building the mechanism first is what made the rest
of Phase 1 a worklist — and it did lengthen it, exactly as predicted.** Building the mechanism first turns items 3 and 4 from a plan into a worklist —
and it may well lengthen that worklist, which is the point.

## The claim the tree is allowed to make, at each phase

| after | 64-bit ISA | 32-bit ISA | Win64 ABI | Win32 ABI | dumps | PE |
| --- | --- | --- | --- | --- | --- | --- |
| today (2026-09-06, after 6.5–6.7, X6, X7 and the Task 62 join) | **hardware for 2283 of 2409 encodings, and the other 126 carry a named "a case cannot be written" argument — the CODE64 gap list is empty** (the shipped-binary percentage is a *different denominator* and comes from `cargo xtask coverage`, not from here) | **hardware where the modes differ** (X1 done: the stack width, `PUSHA`/`POPA`, the counter branches, BCD, the decode divergences, the strings); dispatched-only elsewhere | hardware | **hardware** (6.7) | **both widths load and run** — x86 by `win32_join_oracle.rs`, out of a **full-memory** dump of a live WoW64 process, against that process's own answers | **both widths load and run.** x64: every mapped byte *and* every page right against a real Windows load. x86: bytes and relocations against `LOAD_LIBRARY_AS_IMAGE_RESOURCE`, **page rights not** — the reference refuses a 32-bit image; and four functions run out of the file through `PeProcess`, across its synthetic TEB/PEB, its import trampolines and a relocated base |
| Phase 1 | hardware, **complete** | unchanged — Phase 1 is a 64-bit phase | hardware | — | yes | no |
| Phase 2 | complete | as X1 left it | hardware | — | yes | **x64, hardware-checked**; x86 not loadable |
| Phase 3 / X4 | complete | as X1 left it | hardware | **hardware** (6.7) | yes | x64 hardware-checked; x86 loadable, and see the row below for how strongly |
| X6 + X7 | complete | as X1 left it | hardware | hardware | **both widths** | **both widths, and they are not the same claim.** x64: bytes **and page rights** hardware-checked. x86: **bytes and relocations hardware-checked** (60,829,696 bytes of 41 SysWOW64 images, 1,084,349 `HIGHLOW` sites, against `LOAD_LIBRARY_AS_IMAGE_RESOURCE`); **page rights are not** — `DONT_RESOLVE_DLL_REFERENCES` refuses a 32-bit image with `ERROR_BAD_EXE_FORMAT`, so no reference on this host carries them. Loading only; **running** a 32-bit function is the Win32 ABI column |

**The x86 PE cell is deliberately two claims and not one.** Its page rights come from the same
`characteristics_to_permission` table the x64 cell verifies against Windows — an argument, and a
good one, but the x64 cell's `false` for `protections_are_synthetic` is backed by 1,508 page rights
compared against a real load and the x86 cell's is not. "Derived rather than invented" and "checked
against Windows" are different claims and this table keeps them apart. The refusal that makes the
second impossible is an assertion
(`rdex/tests/pe_process_host_oracle.rs::a_thirty_two_bit_image_cannot_be_mapped_executable_from_this_host`),
so a Windows that starts accepting such a mapping arrives here as a red test rather than as nobody
noticing.

**"Today" has caught up with the last forecast row.** X6 landed on 2026-09-06, so every cell of
the 2×2 loads, and the rows below this one are no longer ahead of it.

**And Task 62 closed the join, so the inference is now a measurement.**
`rdex/tests/win32_join_oracle.rs` cross-compiles one 32-bit fixture, runs it as a **real WoW64
process** — which is where the expected answers come from, printed by the fixture itself, never
written down in the test — and then runs the same functions out of the **PE file** through
`PeProcess` and out of a **full-memory minidump of that very process** through `MinidumpLoader`.
Seven comparisons, all agreeing, each naming the seam its answer depends on:

| cell | rows | seams crossed |
| --- | --- | --- |
| PE, at the base `PeProcess` chose | `arithmetic`, `loader_world`, `calls_import` | the image mapped and page-protected by the loader; the synthetic **TEB** and **PEB** it builds and `VMContext` points `FS` at (`NtTib.Self` two ways, `PEB` two ways, `ProcessHeap`, `ImageBaseAddress`, `NtTib.ExceptionList`); the **import trampolines** `bind_pe_imports` writes into the image's own IAT, from the 32-bit band at `0x7040_0000` |
| PE, deliberately **relocated** off the preferred base | `loader_world` | the above, plus `HIGHLOW` relocation and **the base the loader published in the PEB being the base it mapped at**. At the preferred base those two numbers are equal and the difference is invisible, which is the whole reason this row exists — the mutation that makes `SyntheticPeb` publish `preferred_base()` leaves every other row green and turns only this one red |
| minidump | `arithmetic`, `loader_world`, `calls_import` | the dump's own captured **TEB** and **PEB**, reached through the `FS` base `MinidumpLoader::get_teb_address` reported; an indirect call through the dumped image's already-bound IAT into the dumped `kernel32`'s real code. No page is invented: `enable_zero_fill` is **off** and `synthesized_pages()` is asserted empty |

**What the join does not cover, stated so it is not read into the table.** The fixture exercises
`Abi::Stdcall32` with four integer arguments and nothing else; the argument-shape matrix
(`double`, `float`, by-value aggregates, `__int64` and struct returns, `__cdecl`, `__fastcall`) is
still `win32_abi_oracle.rs`'s, and **that oracle still does not use `PeProcess`** — the two files
cover different halves of the same square and neither subsumes the other. The x86 PE cell's **page
rights are still not hardware-checked**, for the reason the paragraph above gives. And the dump
cell needs `MiniDumpWithFullMemory`: a `MiniDumpNormal` dump of the same process is 14,839 bytes
and carries no code, so every call out of one fails at the callee's entry — measured, and stated in
the file.

**Measured by breaking it.** Seven mutations were injected into `rdex/src` and reverted from a
preserved copy. Six turned the oracle red and one is provably unobservable: making
`SyntheticPeb` publish the preferred base (only the relocated row, by exactly `0x0F0F_0F0F`);
taking the 32-bit trampoline band from the x64 layout (`validate` refuses it, everything red);
filling a 32-bit TEB at the **x64** field offsets (both PE world rows, by exactly `0x1111_1111`,
with the arithmetic and import rows staying green); dropping the 32-bit `NtTib.ExceptionList`
terminator (by exactly `0x8888_8888`); leaving one import's IAT slot unwritten (the import row
lands in the **could-not-run** bucket the ratchet caps at zero). The unobservable one is
`PeProcess::write_pointer`'s 4-byte arm replaced by `write_u64` — green everywhere, exactly as
that function's own doc comment says it must be, because every value it stores fits and the extra
bytes are zeroes over zeroes. **One of the seven is caught by nothing else in the tree**: taking the
`FS` base from the layout's TEB band instead of the process's own `get_teb_address`, which is
identical for a `PeProcess` and wrong for a dump. Every other `rdex` test binary stayed green;
only the dump cell noticed. That is the measurement of how much of this was previously unmeasured.

**The 32-bit column said "hardware" at every row before this measurement.** It was reading across
from the expectation file, which proves a dispatch arm exists — not that the arm is right in
32-bit mode. X1 changed that where the modes actually differ, and `census.rs` prints what stands
behind it on every run rather than leaving a figure here to go stale.

**And the 64-bit cell has now earned the same criticism.** "Hardware, 85.6% of encodings" is the
real-binary coverage figure — a different denominator, and a true one — but P1.12 measured that
**1049 of 2402 dispatching CODE64 encodings had never been compared against silicon** — **0 after the ALU, shift/CMOV, EVEX, BMI, vector-VEX and final batches**, with 131 carrying an argued exemption. The CODE32 figure still moves, so `census.rs` prints both rather than this file
pinning it. Reading
"hardware" across from a dispatch-arm count is exactly what this branch faulted the 32-bit column
for, and the fix is the same: the cell says what it can prove, and the rest is work with a number
on it.

The gate is local and stays local, by decision — see P5.1.

## Four crates, asked about and answered by measurement — 2026-09-11

Asked whether `memmap2`, `redb`, `bincode-next` and `petgraph` would be useful. Answered against
the tree rather than by taste, and written down so the question is not re-opened from zero.

- **`memmap2` — already here.** `rdex/Cargo.toml:13`, version 0.9, behind the minidump loader. It
  is also the source of the one `#[allow(unsafe_code)]` in `rdex` (the mmap keepalive in
  `minidump_memory.rs`), which is argued at its site. Nothing to decide.

- **`bincode-next` — no, and the argument already exists in the code.** `remu64/src/trace.rs`
  carries a section headed "Why there is no serialization dependency": the codec is ~207 lines
  written by hand and read back by hand, with `tests/trace_delta_test.rs` behind it. `remu64` has
  exactly three ordinary dependencies and is the one crate that publishes cleanly, so each one is
  an obligation to its consumers. Replacing working, tested code with a dependency trades less
  code in one file for more code in the build graph. **What would reopen it:** a second consumer
  of the trace format in another language, where a hand-rolled codec has to be reimplemented
  rather than reused.

- **`redb` — no. It solves a problem this project does not have.** Nothing needs durable keyed
  storage: traces are files, and the census and mutation records are text checked in beside the
  thing they measure, which is deliberate. **What would reopen it:** a handler database that must
  survive across runs *and* be queried rather than re-read whole — and note that being merely
  large is not enough, since a file read once into memory is simpler than a transactional store.

- **`petgraph` — not now, but this is the one with a real future place, and the criterion is the
  point.** Grepped the whole workspace: **nothing builds a graph today**. The only hits for
  `successor`/`predecessor`/`adjacency` are those words used in English inside comments. Taking a
  graph library before there is a graph means choosing the data structure before the problem is
  known.

  The next analytical step after the dump → handler → delta loop (`458966c`) *is* a graph: which
  handler leads to which. When that arrives, **the question is not "petgraph or nothing" but
  "petgraph or an adjacency map"**, and the criterion is **whether we need its algorithms, not its
  structure**. Edges in a `HashMap` are a few dozen lines and this project has the precedent
  (`trace.rs` above). `petgraph` earns its place at the first algorithm that does not: a
  **dominator tree** for structure recovery, strongly-connected components for loop detection, or
  topological order. Writing dominators by hand is not a 200-line job, and that is the line.

  Recorded now so whoever reaches that point inherits the criterion instead of re-deriving it, and
  so that "we already looked at petgraph" cannot be read as "we already rejected it".

## An outside document set, surveyed 2026-09-11 — two usable claims, both unverified

`D:\GitHub\V\docs`: 16 Markdown files, 421 KB, in Russian, on VMProtect 3.5.1 internals and how
to undo them. Surveyed by a read-only reconnaissance agent; nothing was copied into this
repository.

**Read the provenance before the content.** Every file's mtime falls inside a single 100-minute
window, and its README grades the set "RESEARCH-GRADE, verified by three independent agents" —
which is cross-checking between language models, not testing against a binary. There is not one
hex dump, one real address, or one sample hash in 421 KB. Some of its Rust is explicitly
non-functional stubs. It cites `intel.cc` line numbers and C++ enum names, which are checkable
elsewhere and are *not* established here.

So everything below is a **hypothesis that is cheap to check against one real sample**, and none of
it may enter this plan as a fact. It contains nothing at all on PE format, minidumps, PEB/TEB
layout, handle tables, or the Windows API surface `rdex`'s shims implement — for that half of the
project it is empty.

- **A priority ordering for the 74-row CODE32 residue (X9).** The claim is that VMProtect's
  `CompileToVM` emits, into VM handlers, exactly the x86-only encodings our residue is made of:
  `PUSHA`/`POPA`, `LES`/`LDS`/`LFS`/`LGS`, `LAHF`/`SAHF`, `JCXZ`, `LOOP`/`LOOPE`/`LOOPNE`,
  `CBW`/`CWDE`/`CWD`/`CDQ`, `BT`/`BTS`/`BTR`/`BTC`, `SHLD`/`SHRD`, `RCL`/`RCR`, `SAR`, `BSWAP`,
  `XADD`, and the FPU control trio `FSTSW`/`FLDCW`/`FSTCW`. The converse claim is as useful:
  **SSE and AVX are not virtualized** — they fall through to native code — which supports leaving
  the AVX-512 refusal and further SIMD work where they are. Note that X9's own finding stands
  regardless: 47 of those 59 residue rows are argued in `mode32_forms.rs` as cases that *cannot*
  be written, so this ordering applies to what is left after that argument, not over it.

- **An architectural decision for the handler graph, to take before the graph is written.** The
  claim is that one logical VM opcode has up to **ten distinct handler addresses**, chosen
  round-robin per emission, so the same encrypted opcode reaches different addresses at different
  sites. If true, a graph keyed by handler address is about ten times larger than the real one,
  and every later analysis inherits that.

  **The response is ours to make and we are unusually well placed to make it.** The document
  prescribes clustering by semantics rather than address and has no way to do it. We do: the
  dump -> handler -> delta loop (`458966c`) runs a handler with known inputs and returns a
  machine-readable state delta, so handlers can be clustered by *observed behaviour* rather than
  by byte pattern or address. That is worth deciding before any graph code exists.

  This also sharpens the `petgraph` criterion recorded above: whether the nodes are addresses or
  semantic classes changes the graph's size by an order of magnitude, and therefore changes
  whether its algorithms are worth a dependency.

**What to do with it:** treat the first as a work ordering to check against one sample before
trusting, and the second as a design note. Neither is a row. If a sample ever contradicts either,
that is worth recording here, because a confident document that turns out to be wrong is more
expensive than no document.

## The instruments, probed rather than trusted — 2026-09-11

An audit item the queue did not have, and now does: **the suite's own instruments had never been
made to fail.** A floor nobody has watched go red is a floor that might be arithmetic on a constant;
a zero-cap nobody has watched go red might be counting an empty set for the wrong reason. Task 64's
§7 enumerated the untried ones; task 86 closed seven numeric ratchets; **task 91 closed the rest of
what was reachable in one pass and is the source of everything below.** Nothing was fixed in it, on
purpose — a probing pass that also rewrites what it probes cannot be audited afterwards.

### What it established

- **`preflight` is sound**, injected two ways: an incapable `HostFacts` produced *at the seam that
  feeds it* stops `cargo xtask gate` at `[1/5]` with exit 1 before any step runs, and making
  `preflight` vacuous reddens all five of its unit tests. This is the load-bearing one: the ~20
  `gate: all 5 steps passed` lines quoted in this week's commit messages are worth what they read
  precisely because the step that refuses a host which cannot run the oracle has now been watched
  to refuse.
- **All thirteen zero-caps are live**, each shown red by moving the *measured quantity* — an engine
  alignment rule, a handler's memory address, an exemption predicate, the solo marking, an aborting
  test binary, the harness's operand vocabulary — rather than by moving the instrument.
- **Eleven more numeric ratchets shown red**, plus `POPULATION_FLOOR` unplanned.
- **§7's open question about the four `SKIPPED_KIND_*` ceilings, answered with evidence.** They are
  not "ceilings in name only" and the pairing with a floor is not what makes them work: a row moving
  between two *non-compared* skip classes leaves `compared` untouched, so no floor can see it and the
  ceiling is the only thing that does. All four went red for exactly that motion with their floors
  still sitting on their measurements.
- **`CODE64_EXEMPT_CEILING` is unreachable by construction while the CODE64 gap list is empty** —
  any widening captures a covered row and `contradicted` reports first. It is the right ratchet the
  day that list is non-empty again, and it is the one that caught the 609 -> 126 correction. Record
  it as covered-by-`contradicted`, not as unprobed.
- **Two ratchets are sensitive but shadowed** (`CODE64_COVERED_FLOOR`, `CODE32_TWIN_FLOOR`): their
  measured values fell below their floors while a stricter sibling did the reporting. Not a defect —
  the run is red either way — but "never seen in a failure message" and "cannot fail" are different
  statements, and only the first is true of them.

### Three defects, and the one sentence they share

> **An instrument that reports *which* inputs it consumed, without pinning *what* those inputs were
> or *how much* work it did, can report an unchanged result about a changed tree.**

- **D1 — the gate's tree digest walks `.rs` files only.** Measured against the real tree with the
  real `tree_digest`: `remu64/tests/isa_surface.expected` can be rewritten and the digest stays
  `3fc7e4e43e23e2fe (293 .rs files)`. That file is read *at run time* — there is no `include_str!`
  anywhere under `remu64/` or `rdex/` — by census, alignment_rule, shape_equivalence, isa_surface and
  cpuid_honesty. So **the gate can report green about a tree it did not test**, and the same holds for
  `Cargo.toml`/`Cargo.lock` (which dependency versions were built), `rust-toolchain.toml` (which
  compiler), `remu64-coverage/samples/` and `.githooks/`. This is task 64's second open question,
  answered: yes, for the non-`.rs` half of the gate's inputs. Not mtime-shaped — a `sed -i` from a
  neighbouring worktree moves the mtime and is still invisible.
- **D2 — `TWIN_BLOBS_PROBED` is measured only at zero.** Cut 4 -> 1, every census number is
  byte-identical and every test is green; a quarter of the probing work disappears and no number in
  this repository moves. At 0 it fires. So the family separates "the probe ran nothing" from "the
  probe ran", and nothing separates "ran once" from "ran four times".
- **D3 — `DRAWS` is measured only near zero.** Halved 16 -> 8, `shape_equivalence` is green with
  identical numbers. At 1 it fires, but only through the *destination* floors; the **source** sweep's
  own ratchets do not move even at `DRAWS = 1`.

D2 and D3 are the same defect in two files: **a constant that sets how much work an instrument does,
pinned by nothing that counts the work.** The numbers these files report are about *which rows were
asked*, never *how hard*.

**Task 92 fixes all three**, with fixed acceptance criteria rather than a description: after the fix,
`TWIN_BLOBS_PROBED = 3` must make the suite red through the new ratchet and not through an existing
row floor, `DRAWS = 15` must do the same in the source sweep, and D1's new test must be shown red by
reverting the extension list to `.rs`-only.

### Two secondary findings worth keeping

- `the_population_nothing_checks` reports **NOT MEASURED and passes** under a bare
  `cargo test --test differential` whenever the sibling binaries are older than the library — which
  is the state every probe that touches `remu64/src` leaves behind. This is the documented design and
  `cargo xtask gate` sets `REMU64_REQUIRE_HANDWRITTEN_CENSUS=1`, so it is not a defect; it does mean
  **a green `--test differential` run is a run in which that whole section measured nothing.**
- `isa_surface`'s two tests answer different questions than their names suggest. Setting a CPUID bit
  the engine does not back (MPX) left `every_claimed_code_is_buildable` green and reddened
  `isa_surface_matches_the_expectation_file`. The buildability check is about the *harness's operand
  vocabulary* and nothing else — a reader of the zero-cap's message ("add the kind to `build`") would
  expect otherwise.

### What is still unprobed, in priority order

1. **The 30 roster modules under `tests/differential/`** (`LEAVE`-shape: a module whose cases could
   all be deleted without a ratchet noticing). Needs a mutation sweep per module, hours each.
2. **The generated authorities** — `xtask coverage`'s output and `mutants.recorded`. D1's fix puts
   them *in the digest*; it does not make them probed.
3. **The `fmt` and `clippy` gate steps**, never injected against. Cheap, and the only two of the five
   steps with no evidence behind them.
4. **`HOST_WINDOW`, `ENGINE_DATA_LEN`, `SCRATCH_LEN`** — the three layout constants task 91 ran out
   of pass for. `CONTEXT_RIP` in the same family turned out to be self-evidencing: a wrong value
   access-violates the test binary rather than passing quietly.

### A fourth instance of D2/D3's class was looked for, and the search failed usefully — 2026-09-11

`DEFAULT_ITERS` (`differential/main.rs:633`) is 256, and the only thing the harness does with
`self.iters` is two loop bounds. On the face of it that is task 91's D2 and D3 again, at the scale of
the whole oracle: if nothing counts the draws, then "2283 covered" could mean "one random draw was
compared" and every coverage instrument would read the same. **It was run rather than argued:**

```
REMU64_REQUIRE_HANDWRITTEN_CENSUS=1 REMU64_DIFF_ITERS=1 cargo test -p remu64 --test differential
test result: FAILED. 257 passed; 231 failed; 0 ignored; 0 measured; 0 filtered out; finished in 12.56s
```

**The hypothesis was wrong, and what is there instead is better than the fix it would have
produced.** The oracle pins its depth not by counting draws but by asserting what the draws
*reached* — `no draw supplied a NaN operand, so NaN propagation went untested`; `no draw supplied a
draw whose lanes were all ordinary finite numbers, so nothing checked the arithmetic itself`. That is
the reach-tally family on `Harness` (`main.rs:2295-2343`): ten of them, each with a doc comment
saying which kind of thing has to be reached and why passing without reaching it is empty agreement —
branch sides, packed reach, string *termination* behaviours, float operand *classes*, BCD *input*
conditions, decode-divergence conditions, the `CMP*` predicate *roster*, FMA operand *relations*,
mask *shapes*, and the faulting cases' `(exception code, offset)` pair on both engines on every draw.

**Where the family stops is the finding.** Red at one draw: avx 52, x87 42, floats 32, packed 17,
x87_mode32 14, strings 12, fma 10. Green: `alu_forms` 9 of 9, `bmi_forms` 17 of 17,
`shift_cond_forms` 11 of 11, `shift_cond32` 7 of 7, `stack32` 3 of 3 — integer value sweeps with no
tally behind them. (`census`, `mode_probe`, `evex_forms` and the stub round-trips are also green and
are *not* draw-based, so they do not belong in the count.) `alu_forms`'s one "went untested"
assertion is about which encoding assembled, not about what the draws contained.

**The claim this supports is narrower than "the integer side tests weakly", and stating it loosely
would be the overclaim this file exists to prevent.** A single random draw may well separate a right
implementation from a wrong one, and the run at 256 does real work. What is missing is the
*instrument*: nothing asserts the draws reached the conditions those instructions' rules are stated
in — carry in and out both ways, a zero result, the sign boundary, shift count 0 and 1 and ≥ width,
an all-zero and an all-ones BMI mask. Reaching them could stop happening — a narrowed `gen_state`, a
case rewritten to draw from a smaller space, a lowered constant — and no instrument in this tree
would move.

**That is the half of the oracle where this project's founding bug happened.** `differential/main.rs`
opens with the ADC carry-out story: a hand-written suite that agreed with the engine across the whole
uninteresting half of the input space. The half with the story is the half with no tally.

**Task 94** extends the family to the integer sweeps, in the order `alu_forms` / `cases`,
`shift_cond_forms` / `shift_cond32`, `bmi_forms`, then a decision about whether a draw-class tally is
the right instrument for a move at all — with instructions to stop when the pass runs out rather than
thin the work across all of them, and to derive every class from a rule the SDM states separately
rather than from the brief. Its most useful output will be a number this repository does not have:
**at which `REMU64_DIFF_ITERS` the integer side starts reaching its own conditions.**

## P5.4, and a TODO file that was lying about three of its five rows — 2026-09-11

`remu64-tui` is the crate nothing in the gate exercises, because nothing in the gate is a terminal.
Task 81 fixed the three defects reachable from the tracer's return type. This is the rest.

**The busy-poll was real and is measured, not asserted.** Both arms of the `event::poll` timeout were
`Duration::ZERO`, with the author's own `from_millis(10)` diagnosis sitting commented out beside
them. The decision is now `app::poll_timeout(goto_pending, serving_protocol)` — a pure function, so
it is testable without a terminal, and the three requirements it balances are in its doc comment
rather than in a comment nobody reads: `ZERO` while a seek is pending (the outer loop *is* the
stepper), 2 ms while serving `remu64-protocol` (that arm is where `process_requests` runs), 100 ms
idle. The cost of the old shape, from two binaries identical but for that function's body, sampled
10 s apart with `(Get-Process).CPU`:

| | run 1 | run 2 |
|---|---|---|
| `Duration::ZERO` | 6.469 s CPU / 10.008 s = **64.6 % of a core** | 6.156 s = **61.6 %** |
| after | 0.031 s = **0.3 %** | 0.500 s = **5.0 %** |

The TUI could not be launched from a tool shell — `enable_raw_mode` needs a console handle — so the
measurement runs through `remu64-tui/examples/idle_cpu.rs`, a provider over synthetic `nop`s driving
the unmodified loop, started with `Start-Process` so it gets its own console. Worth keeping: it is
the only way this crate's event loop can be measured non-interactively.

**`TraceResult::memory_snapshot` no longer carries an `Option` its own constructor cannot leave
empty.** Two `unwrap()`s went with it, and the injection that reddened the old shape
(`called Option::unwrap() on a None value`) **no longer compiles** against the new one, which is the
difference between a test and a type. Outside `#[cfg(test)]` the crate had only three `unwrap()`s;
one more was keystroke-reachable (`ui.rs` `draw_command_bar`, reached by `:`, guarded by a *separate*
`is_some()` four frames up) and was collapsed into one binding. The other two were left, with reasons.

**Three of `TODO_REFACTOR.md`'s five rows were false.** Config hot-reloading, symbol resolution and
config error reporting all work today — the row the brief ranked highest, symbol resolution, was the
most stale of the three, and lists as *future* work a pointer-chain-with-symbols that `ui.rs` already
does in three places. The skip toggle was **true in effect and wrong about the cause**: nothing was
"stored in app but not synchronised", the `s` handler was a `debug!` and two commented-out lines. It
is now a tri-state `AppState::skip_overrides` — so `s` can *undo* a skip the config file asked for,
rather than being a one-way switch on exactly the instructions a user toggles most — folded on each
frame by `tracer::apply_skip_overrides`. The display-name row was true and is fixed.

The file is rewritten as a record of what each row turned out to be. A deleted row comes back from
history; a row that says "this was checked on 2026-09-11 and was already working" does not.

**How a terminal gets tested, decided and applied:** lift decisions into pure functions, render the
rest into `ratatui::backend::TestBackend`, which ships with the pinned 0.30.2 — **no new dependency**.
17 → 27 lib tests, every one of them shown red first.

### Found and deliberately not fixed

- **At 120 columns the Controls panel is nine columns wide and every line in it truncates.** It gets
  whatever is left of the right-hand half after the fixed 51-column CPU panel. Found by the draw test,
  whose first red was on `j/k` rather than on the key it was written for. The fixture renders at
  200×44, so nothing else in the suite sees it.
- **Breakpoints (P5.4's remaining feature) were not taken, and the reason is the deliverable.** The
  brief's instruction — "a breakpoint is a set where there is currently one address, reuse
  `until_address` rather than adding a second stop path" — is right up to the point where the set
  meets `TraceEnd`. Today `ReachedStop` means *the trace is the whole function*, and that is only
  true because every provider passes a return sentinel. A homogeneous set makes `on_pre_code` unable
  to tell "returned" from "user paused", which revives precisely the confusion task 81 undid. The
  design that does work — two labelled sources, one address check, `ReachedStop` carrying the address
  that stopped it — is recorded in the report for whoever takes it.

## The three defects, fixed — 2026-09-11

Task 92, acting on task 91. Each fix carries the red it produces, and each was reddened a second
time by the controller at a different constant than the wave used, so no acceptance rests on one
person's injection.

**D1 — the digest now covers what the gate's result depends on.** Two lists, because one cannot
reach both places: an extension allowlist (`rs, toml, lock, expected, recorded, list`) under
`DIGESTED_ROOTS`, and a list of exact paths outside them — `Cargo.toml`, `Cargo.lock`,
`rust-toolchain.toml`, `.cargo/config.toml`, `.githooks/pre-push`, the last of which has no extension
at all. `target/` is still excluded by directory name during the walk, now with a test for that.
`.md` is deliberately out: a document does not decide a test result. Paths hash workspace-relative,
so two worktrees of one commit digest the same.

`tree_digest` returns a `Tree` that keeps a per-file hash, so **"the tree changed" now names the
file**, on the mid-run path and the end-of-run one, with a sentence about `Cargo.lock` specifically —
because cargo can rewrite it during a run, and "something moved" without a name is the same defect
one level up.

Reverting the allowlist to `["rs"]` produces, verbatim:

> `remu64/tests/isa_surface.expected decides what the gate reports and is not in the digest;`
> `digested 298 files (293 .rs + 5 data files)`

**Verified again from outside, on content rather than on arithmetic.** Two gate runs differing by one
appended newline in `isa_surface.expected`, each failed early at `fmt` so the attribution line prints:

```
041c78cc3ea42488 (295 .rs + 16 data files)   ← a formatting violation only
a084eb6c5236d350 (295 .rs + 16 data files)   ← the same, plus one byte in .expected
```

Same file count, different digest. Before this fix the digest did not move at all. That the count is
identical in both is the point: **the count could never stand in for the coverage**, which is why the
pass line now says what it digested rather than only how many `.rs` files it found.

**Two dead lockfiles were deleted in the same commit, because D1 is what exposed them.**
`remu64/Cargo.lock` and `rdex/Cargo.lock` are dated 31 July, from the "Rename crates" commit — before
this became a workspace. Cargo reads only the root lock in a workspace, so they decide nothing; the
proof they are not merely stale but describe a world that no longer exists is that
**`remu64/Cargo.lock` does not contain `iced-x86` at all**, which `remu64` has depended on throughout.
Adding `.lock` to the digest would have carried them in under the heading "which dependency versions
were built", which is the precise kind of untrue label D1 was written to remove. The data-file count
went 18 → 16 with them.

**D2 — `TWIN_BLOBS_PROBED` now has work under it.** Measured: **1,868 `(row, blob)` probe executions
over 1,575 rows**, and **33 rows carried to four or more distinct blobs**. Two floors, at exactly
those numbers, measured and not multiplied. The deep-rows floor uses its own literal
(`TWIN_DEEP_DEPTH = 4`) rather than reading `TWIN_BLOBS_PROBED`, so it cannot follow the cap
downwards — at cap 3 it is zero. At cap 3 exactly one of 28 census tests fails and it is the new
ratchet's; every existing row floor stays on its measurement. At cap 2 (the controller's own
injection) the message reads:

> `the mode-equivalence probe did only 1782 (row, blob) executions, below the floor of 1868, while it`
> `was still asked about 1575 rows (floor 1575). So the same rows were probed less hard.`

**D3 — `DRAWS` likewise.** `Verdict::draws_run` counts draws *spent*, past every early return, so it
is a count of work done rather than `rows × DRAWS` assumed. Floors 21,840 (CODE64) and 20,384
(CODE32). At `DRAWS = 15` the two source-sweep tests go red through the new ratchet while
`executed 364 (floor 364)` / `284 (floor 284)` stay exactly on their measurements — which is the
acceptance shape, because the destination floors were the only thing that could see `DRAWS` before
and they could only see it at the very bottom of its range. At `DRAWS = 12` (the controller's
injection) both source sweeps name the distinction the row counts cannot make:

> `the CODE64 source sweep compared only 16380 drawn states, below the floor of 21840, while 1365 rows`
> `were still compared (floor 1365). The same rows were compared under fewer states, which a row count`
> `cannot see.`

**Left open, deliberately:** the destination sweep now carries an unused `draws_run`. Flooring it is
one line plus a measurement, and it was kept out so this task's acceptance evidence stayed about the
sweep that had no instrument at all.

### The destination sweep's draw budget, closed the same way — 2026-09-11

Task 92 left `Verdict::draws_run` unused in `compare_destination` and queued the floor as "one line
plus a measurement". It was neither quite: the count belongs **before** the `Ok` arm, because a
refusing register destination is not a skip in this sweep the way it is in `compare` — it costs a
full comparison against every memory shape, and a draw whose work was the refusal agreement is a
draw spent.

Measured: **5,856 drawn states (CODE64)** and **4,608 (CODE32)**, floored at exactly those. The
numbers are exact rather than approximate — `(364 executed + 2 refusal-only) x 16` and
`(284 + 4) x 16` — which says something the floor now protects: **no row in this sweep leaves the
loop early today.** The first one that does will be caught by the difference.

The field's doc comment argued that the destination sweep needed no count because its budget was
visible to `DEST_COMPARED_FLOOR` through the four immediates it rotates over `DRAWS`. That claim is
corrected in place: it holds only at the very bottom of the range. `DRAWS = 1` does drop `executed`
below its floor; `DRAWS = 8` leaves every destination number identical. At `DRAWS = 15` the file now
goes red in **four** places instead of two, with `executed 364 (floor 364)` and `284 (floor 284)`
still sitting exactly on their measurements — so the new ratchet speaks for itself rather than from
behind a sibling.

### The Controls panel, and a minimum width the layout now knows — 2026-09-11

Task 93's draw test found it and left it: at 120 columns the Controls panel was nine columns wide
and every line in it rendered truncated. It got whatever was left of the right-hand half after the
fixed 51-column CPU panel, and the test that found it renders at 200x44, where there is room.

The right column holds nothing elastic — the CPU panel is a fixed width of register names and hex,
the Controls panel a fixed list of key bindings — so it is now sized to what it needs and the
instruction list, the only panel that can use more room, takes the rest. On a 200-column terminal
that widens the disassembly from 100 to 119.

**The Controls panel's minimum is derived from its own lines**, not written down: a hand-written 30
goes stale the first time a key is added, and the defect being fixed is a panel that renders
truncated while every test passes.

**Below 111 columns the layout refuses and names the number** — 30 for the disassembly, 51 for the
CPU panel, 30 derived for the controls — instead of drawing panels each cut off at a width it cannot
say anything in. A truncated panel is worse than an absent one: it looks like documentation.

Both tests were shown red first: `9 wide and needs 30` at 120 columns, and `at 110 columns, one
below the 111 this layout needs, the panels were rendered anyway`.

**A recurring defect, now seen three times and worth naming:** a `\` line continuation inside a
string literal is collapsed by rustfmt into one line, and the source indentation is baked into the
message a user reads. It has now appeared in `tree_attribution`, in three literals across the TUI
(one predating task 93), and in four literals this controller wrote while fixing the previous three.
`grep -n '"[^"]*\S   \+\S'` finds them. Worth a lint before it appears a fourth time.

### The integer reach tally, and what it found on its first honest run — 2026-09-11

Task 94, acting on the measurement above. An eleventh member of the reach-tally family —
`IntReach`/`IntTally` in `differential/main.rs` — built to the family's existing shape and applied to
`cases.rs` (additive, carry, logic) and all of `alu_forms.rs`.

**The classes are derived from the instructions, not from the brief.** Every flag a case compares
must have come out both set and clear — each flag is its own line of the SDM's "Flags Affected" and
its own line in a handler — plus, for `ADC`/`SBB`, an incoming `CF` reached both ways, because there
`CF` is an **operand**. The wave explicitly refused "operands equal/unequal" and "a zero result" as
separate classes: those are the `ZF` rule with the flag's name taken off, and two names for one claim
reads as twice the coverage. The brief's "a borrow across the whole width" was left undone rather
than approximated — it is a property of a `sub`/`sbb` *pair* and this roster has no such chain.

**On its first honest run `alu_forms` reported 102 unmet classes.** The substance of it: **92 of its
137 rows had never once produced a zero result**, so "ZF is set if the result is zero" had never been
compared against silicon for any of them. (Ten further rows are `or r/m,imm` forms that cannot
produce a clear `SF` — every immediate in that file has its sign bit set on purpose — and those were
subtracted with the argument written at the subtraction. The `ZF` gap is stated structurally, decoded
off the bytes rather than off case names.)

**The red was produced by narrowing the generator, never by editing an assertion.** With `CF`
removed from `gen_state`'s RFLAGS draw:

> `adc r64,r64: no draw arrived with CF set, so the incoming carry was never an operand and this
> case ran as its carry-free sibling`

— **and no divergence lines at all.** Nineteen ADC/SBB encodings agreed with the hardware on every
draw while never being handed a carry. That is the ADC story in `differential/main.rs`'s own header,
reproduced by an instrument that did not exist when it was written.

**`DEFAULT_ITERS` moved up, 256 → 320**, which is the opposite of what this line of inquiry expected
to find. `alu_forms` is first satisfied between 97 and 104 draws and `cases::` at exactly 196 — so
256 carried about 23 % headroom at one seed, and seeds 1 and 12345 leave `sbb al,imm8` and
`sbb eax,imm32` without a set `OF` at 256. All seven seeds tried are satisfied at 320. The constant
now carries the measurement that earned it instead of being a bare `const` nothing depended on.

**Verified independently at merge**, by a probe distinct from either of the wave's: the satisfaction
table itself. At `REMU64_DIFF_ITERS=96`, one unmet class (`cmp ax,imm16`, `OF` never set); at 104,
none. Exactly as reported.

**Not attempted, with reasons given rather than omitted:** `shift_cond_forms` / `shift_cond32` /
`bmi_forms` need an *input*-class tally of a different shape and are a wave, not a tail.
`transfers` / `stack32` are left alone on the argument that a draw-class tally is the wrong
instrument for a move, and `transfers.rs`'s absolute-address normalisation already pins what those
cases are actually at risk from.

### A recurring defect in what failure messages say, and the lint that ends it — 2026-09-11

Rust's string-continuation escape strips the newline **and** the next line's leading whitespace. But
`rustfmt` will rejoin a literal it decides fits differently, and then that indentation becomes
ordinary spaces inside the message a reader sees:

> `the run must stop *at* the timeout: RAX counts the iterations that          actually ran`

This project treats a failure message as the evidence it hands the next person, so a ten-space hole
mid-clause is a message that has already begun to mislead. It was found in `tree_attribution`, in
three TUI literals, in two a wave wrote, and in four the controller wrote **while fixing the first
three** — which is what made it a wave rather than a note.

**The controller's count was wrong twice, and the wave corrected it precisely.** "47 lines in 17
files" turned out to be two different numbers that coincided: **30 lines in 15 files are the defect**
and are rewritten; **17 lines in 3 files are deliberate layout** and are left alone (16 of them the
column alignment in `remu64-coverage`'s report, one a padded label in `xtask`). The 47 is the number
of distinct space-runs inside those 30 lines — `x87_state_test.rs` has two lines carrying five each.

The controller's other correction was itself wrong: the scan **was** already literal-aware across
lines and did track line, block and doc comments, which is why it landed on neither the 68-hit count
(a scanner that runs past a closing quote) nor the 306-hit count (one that lets a `"` inside a `//`
comment flip its state). The wave pinned the controller's example as a unit test rather than arguing
about it.

**The lint** — `no_string_literal_carries_indentation_baked_into_the_middle_of_it` in `xtask`,
walking the same roots the digest does, hand-rolled, no dependency. Three layout shapes are *rules*
with their own tests: indentation after a message newline, a label padded to its `:`, and a `#`
header or block indent. `BAKED_RUN_EXEMPT` has exactly two entries — the CPUID brand string, which is
48 exact bytes the emulator reports about itself, and `xtask`'s usage table — each proved
load-bearing by a test asserting the literal is excused *and* that the same shape with other text is
still reported. Raw strings are lexed so the scan keeps its place and then left alone: a raw string
has no escapes, so no continuation, so this defect cannot be created in one.

Verified at merge by a probe the wave did not run: a run placed mid-clause on the **second physical
line** of a multi-line literal, in a file the wave never touched, is reported as
`remu64/tests/mem_fault_test.rs:1995:42: 10 spaces in ...`. The controller's first attempt at that
probe was itself wrong — a run at the *start* of an interior line is the deliberate shape the lint
codifies as a rule, and the lint was right to stay green.

### The sixth file in the mutation scope, and a fault the oracle could not reach — 2026-09-11

Task 97, taking §7's biggest bucket one roster at a time. `arithmetic.rs` was chosen by the day's own
measurement rather than by size: task 94 had just shown the integer rosters had no reach tally at
all, and this is the family of the founding ADC bug.

**221 mutants, 206 caught, 15 survivors, 0 unviable, 0 timeout.** Five were real gaps, all closed and
each confirmed dead by re-injection. Ten are unobservable and argued as a group.

**The one that matters — `IDIV`'s quotient-overflow `#DE`.** The mutation `|| → &&` makes the range
check unsatisfiable, so `IDIV` can never fault and writes a silently wrong quotient, with the whole
suite green. The cause is structural, not an oversight: **`DivPlan` deliberately makes `#DE`
architecturally impossible**, because a fault inside the JIT stub would kill the test process. So the
path is reachable in the engine and unreachable in the oracle *by construction* — which is precisely
the shape a differential suite cannot see about itself. Its three siblings on the same line **were**
caught: both boundaries were reached, only the faulting side was not. Closed by five hand-written
tests, each pinning a direction together with the value one step inside it.

**Three-operand `IMUL` overflow thresholds (4 mutants).** Every three-operand row multiplies a drawn
register by a *fixed* immediate, so no draw lands the product on the `±2^(n-1)` boundary. The
diagnosis is proven rather than guessed: the **two-operand** form's identical lines were all caught,
because there both factors are drawn. Closed by six `cases.rs::multiply` rows with immediates `+1`
and `-1`, which reach the boundary by construction from `EDGE_VALUES`.

**The negative result is worth as much.** Nothing survived in ADC, SBB's carry rule, NEG, INC/DEC or
ADCX/ADOX. The family that supplied this project's founding bug is now the best-tested code in the
file.

**Forecast 4 h 40 m, actual 5 h 49 m — 25 % over**, and the weak term is named: not the measured cost
(221 mutants; suite 200 s at `DEFAULT_ITERS=320`; incremental rebuild 26.6 s) but a parallel
efficiency *borrowed* from the `data_transfer` record. Real efficiency on this host is **2.18×**, not
2.98× — worth using directly the next time this is forecast. `REMU64_DIFF_ITERS` was never lowered.

One ratchet moved, upward: `TWIN_PROBE_EXECUTIONS_FLOOR` 1868 → 1872, measured by running the census
both ways. Covered counts unchanged, so **the same rows were asked harder** rather than new rows
being covered.

**Verified at merge by two mutations the wave did not try**: the `IMUL` threshold shifted by one in
the *opposite* direction (caught by `cases::multiply`), and only the **low** side of `IDIV`'s
two-sided range check removed (caught by `idiv_quotient_below_the_destination_range_is_a_divide_error`,
one of the five new tests). Engine source byte-identical throughout.

**Twenty-nine roster modules remain.** This one took most of a day for a 1,000-line file.

### The twelfth tally, and the first whose subject is what the engine was handed — 2026-09-11

Task 98, taking the three rosters task 94 named and refused. `SelectorReach`/`SelectorTally` in
`differential/main.rs`: where `IntTally` asks what the *result* did, this asks whether the roster ever
drew the **operand that selects the behaviour**, because that is what the architecture's rules for a
shift or a bit extraction are stated over. **52 rows instrumented, 146 class claims** — 4 in
`shift_cond_forms.rs`, 28 in `shift_cond32.rs`, 20 in `bmi_forms.rs`.

**What it refused is worth more than what it built**, and the arguments are in the code at the
refusal:

- A **drawn** count of 1 is not a class: its only separately-stated rule is `OF`, and a row that draws
  its count cannot compare `OF` at all — which is the exact defect `IntTally`'s own stray check
  refuses.
- The all-zero and all-ones masks for `PDEP`/`PEXT` are not classes: `bmi_forms.rs`'s own header
  already argues they separate nothing, so **those two instructions carry no tally**.
- A `BZHI` index of zero is the `ZF` rule with the flag's name taken off.
- The width-boundary pair is dropped at 32 and 64 bits, because the 5- and 6-bit mask makes the
  predicate constantly false; `MASKED` is dropped for the `and ecx,15` double-shift sequences, and
  `ZERO` for `SARX`/`SHLX`/`SHRX`, whose rule is about flags they never write.

**The first honest run was red on its own and killed one of the proposed classes.** Two 8-bit rows
never drew a masked count of exactly 7 in 320 draws — `gen_value`'s edge table holds no low byte
congruent to 7 modulo 32, and neither do its near-misses. Buying that class would have cost **12× the
iterations for a value the SDM never names**, so it was replaced by the predicate's actual other
answer (`SEL_COUNT_BELOW_WIDTH`) with the measurement recorded on the constant. A class that is
expensive *and* not a separate rule is decoration with a price tag.

**Both reds came from narrowing `gen_state`** (RCX pinned to `4`, then to `0x00FF_FF20`), never from
editing an assertion, and `grep -c "diverged from the hardware"` returns **0** for both: those rows
agreed with silicon on every comparison while never being handed the input that separates
implementations. `state.rs` is not in the diff.

**The satisfaction table, bisected over four seeds.** Worst is `bmi_forms::bmi_at_bitness_32` at
**101 draws**, then `bextr_packs_a_start_and_a_length` at 90; everything else under 52. All well
inside 320, so **`DEFAULT_ITERS` is left alone** — the first of these waves not to move it.

**Verified at merge**, and the 101 is exact: red at `REMU64_DIFF_ITERS=100`, green at 101. Note the
controller's first attempt at this check ran seeds 1, 12345 and 7 and found all three green at 100 —
the 101 belongs to the **default** seed, which is what "worst of four" meant.

**One figure in the brief was wrong and the wave corrected it.** "The differential suite already costs
~200 s at 320" is census's first-run sweep over 116 sibling binaries, which caches; the differential
binary itself is 7.8–8.3 s at 320 with `--skip census`. The 12× rise considered above would therefore
have added ~90 s per run and per mutant, not ~40 minutes.

### The seventh file, and the sentence that limits every reach tally — 2026-09-12

Task 99 swept `bitwise.rs`, the engine under the roster task 98 had instrumented the day before.
**579 mutants, 483 caught, 93 survived, 0 unviable, 3 timeout, in 14 h 58 m.** Every survivor carries
a `reason:`, and **none is a real gap** — so no oracle case was added and no census number moved.

**16.1 % survived against `arithmetic.rs`'s 6.8 %, and the difference is structural.** This file
computes four flags the SDM leaves *undefined*, and a correct oracle must not compare any of them.
The 93 are 48 unreachable (`match size` arms only VEX r32/r64 encodings reach), 26 arithmetic no-ops
(20 disjoint-operand `|`→`^`, dead guards after an early return, rotate counts `rotate_left` reduces
itself), and **19 of the task-97 shape** — PF in six BMI handlers, `BEXTR`'s SF, and `SHL`'s CF at a
count equal to the operand width.

### The finding, and it is a limit on the whole tally family

Task 98's `SEL_COUNT_PAST_WIDTH` **is reached** — the draws get there — and `bitwise.rs:230`'s mutant
survives anyway. `Case::flags_for` (`differential/main.rs:2265`) returns `self.flags & !CF` for every
`.cl_shift(w)` row whose masked count is `>= width`, which is **correct**: the SDM leaves SHL/SHR's CF
undefined there.

> **The class is reached but not compared.** A reach tally measures the *input* space and cannot
> measure the *output* space. A class can be drawn on every iteration and separate nothing, if the
> row must not compare the flag that class decides.

That is the task-97 shape one flag along — a state the engine can reach and a correct oracle must
refuse to look at — and it is now the header of the new block in `mutants.recorded`. It bounds what
tasks 94 and 98 bought: they closed the "were these inputs ever drawn" hole, and they cannot close
the "is this output ever compared" one. Nothing in the current machinery can; mutation is the only
instrument that sees it.

**Not closed, deliberately.** Closing any of the 19 would mean deleting engine code, or asserting
remu64's own choice of an undefined flag — which pins a decision rather than checking one.

### Two process results worth keeping

**The three timeouts are real and were re-measured alone.** All on one line — `PDEP`'s
`mask_copy &= mask_copy - 1` — and all three make the loop non-terminating rather than wrong. On an
idle host: `3 mutants tested in 25m: 3 timeouts`, baseline green in the same run. They stay in
`timeout` rather than being folded into `caught`. (The controller had suspected them of being
artefacts of a `cargo xtask gate` that ran concurrently for 2073 s; that suspicion was wrong and
checking it cost 25 minutes.)

**Forecast 7 h 45 m, actual 14 h 58 m — and the parallel efficiency was wrong a second time**: 1.39×
measured, against the 2.18× the brief carried forward from task 97. The measured per-mutant terms
(23 s incremental rebuild, 256 s suite, 96 s caught-mutant cycle) were all right. Two reasons the
next brief must carry instead of a number: `-j 4` jobs are each multi-threaded, so they oversubscribe
a 16-core host rather than scale; and **efficiency is a function of the survivor rate**, because a
caught mutant aborts at the first failing binary (96 s) while a survivor pays the whole suite (256 s).
2.18× came from a file with a 5 % survivor rate; this one had 16.6 %. **Forecast the next file from
its own expected survivor rate, not from a borrowed constant.**

**Verified at merge by a probe of the record's gate property**, which is what this diff actually is:
changing one survivor's line number from 686 to 687 — leaving the count at 93 — produces
`MUTATION RECORD MISMATCH`, naming the unnamed survivor *and* separately noting the recorded line
that no longer survives. Deleting the entry instead produces `MUTATION RECORD MALFORMED`, naming the
count/identity disagreement. The record fails on both sides, which is what makes it a gate.

### The oracle was not looking where the bug was visible, and it was not one instruction — 2026-09-12

Two real engine bugs reached `main` from *another project's* differential oracle (`ae06a7e`,
`b26880b`), in instructions this census counts as covered. Task 100 asked why, and the answer was not
bad luck either time:

- **`SHRD`'s `OF` was never compared.** `cases.rs` declared `.defined(CF | PF | ZF | SF)`. The engine
  compared `MSB(dst)` against `MSB(src)` instead of `MSB(result)` — wrong in all four host
  measurements — and the suite stayed green because the flag was outside the comparison.
- **`XADD`'s same-register form was never assembled.** Every case used two distinct registers, and the
  bug was a write-order bug, which is unobservable unless `SRC` and `DEST` are the same register.

These are task 99's sentence with names on it: *a reach tally measures the input space and cannot
measure the output space.* One flag not compared, one form not built.

**`SHRD` was not special — it was the one with a live bug in the gap.** Taken from the run rather than
from grep (`exclusions::note` in `Harness::run_all` inventoried **524 distinct `(case, excluded)`
pairs** in one pass; grep finds 280 `.defined(...)` sites and one of them expands to 128 rows):

- the **entire counted shift and rotate family** declined `OF` at counts 0 and 1;
- `BT`/`BTS`/`BTR`/`BTC` declined `ZF`, which the SDM calls *unaffected* — while `final_forms.rs` had
  been saying `CF | ZF` for the same instruction all along, so two files in one suite disagreed and
  nothing noticed;
- `CMPXCHG8B`/`16B` and `ARPL` each declined five *unaffected* flags;
- sixteen `.defined(0)` sites conflated "writes no flags" with "leaves them undefined" — `MOV`,
  `SALC`, `LDMXCSR`, the `MOVSX` and `LOOP` sequences now compare **preservation**;
- the **`BT` family had no memory operand at all**, an exemption written into `final_forms.rs`'s trap
  5 and delegated to a hand-written test. Three bit-string rows added, shown red by mutating the
  signed `>> 3` to a logical shift.

**Both original bugs are pinned by cases shown to catch them.** With `ae06a7e`'s pre-fix formula
restored, nine rows across both modes go red — and `double_shifts_with_an_immediate_count` stays
green, correctly, because its counts are 37 and 43. With `b26880b`'s pre-fix order restored, all four
same-register `xadd` rows go red; the new `xadd [rbx], rbx` row stays green there and is the only
thing in the suite that catches the *other* wrong fix (SRC-first everywhere).

**The exclusions are now a ratchet.** `differential/exclusions.rs`: 18 rules, exact in the mask and
loose in the name, refusing from inside `run_all` any case that declines a flag without a recorded
reason. Shown red by putting one `BT` row back to `.defined(CF)`. One of the wave's own assertions
broke and was **inverted rather than deleted** — declining *less* needs no permission, because that
direction goes red on its own.

**Verified at merge by a probe neither restoration repeats**: `BT` made to write `ZF`, which the
architecture says it leaves alone. Caught, and the failure line reads `(comparing CF|ZF|DF)` — a flag
that was not in the compared set the day before.

`MODE32_CASE_FLOOR` 544 → 546 and `ROSTER_ENCODINGS` 179 → 185, both up. The `Code` census does not
move: all 27 new rows claim encodings already claimed, which is task 99's point restated — coverage
of an *encoding* is not coverage of its *outputs*.

### What this changes about the plan

Twenty-eight roster files remain, and the mutation sweeps that find this class cost 6 h
(`arithmetic.rs`) to 15 h (`bitwise.rs`) each. **There are now two instruments for it, and the second
is an order of magnitude cheaper.** A roster walk finds "this flag is excluded from comparison" and
"this form is never built"; mutation remains the only thing that finds what a walk cannot name —
`IDIV`'s unreachable `#DE`, the nineteen undefined-flag survivors. Sweep for what a list cannot
reach; walk for the rest.

**One pre-existing floor is reported rather than absorbed**: `HAND_WRITTEN_ROW_FLOOR` is 1070 against
a measured 1072. This task touched nothing under `remu64/tests/` outside `differential/`, so the
slack is older than it and is left for whoever earned it to raise.

### Half of every 128-bit vector answer was not being compared — 2026-09-12

Task 101 asked task 100's two questions of the side where the outputs are not flags. New instrument
`differential/upper_half.rs`, hooked into `Harness::run_all` beside `census::record_codes` and
`exclusions::note`: it decodes each case's bytes and asks iced which registers the blob writes, under
which encoding. Full run, **2,896 `(case, class)` pairs** — taken from the run, not from grep, which
is the method task 100 proved.

**160 distinct VEX.128/EVEX.128 cases never compared bits 255:128 at all.** Not weakly — absent:
`gen_state` seeded the upper half only when `wide`, `remu::run` read it back only when `wide`, and
`compare` looked at it only when `wide`. **113 of them came from one helper**, `avx.rs`'s `vex_int`,
whose comment read *"even though it never touches the upper half"* — of a VEX.128 instruction, which
touches it on every execution, because zeroing bits 255:128 is what VEX.128 *is*.

Also found: four engine files with a legacy XMM write had no wide case anywhere, and
`legacy_sse_wide.rs`'s "one per family" prose was wrong — it credited `comparison.rs` to `PCMPEQB`,
which lives in `packed_integer.rs`. Four `faults.rs` rows are VEX.256 and were not `.wide()`, so half
a 256-bit answer was compared by neither engine. The packed VEX binop path had no `dest == src2` row;
all 24 aliased rows in the suite were scalar.

**The evidence is the strongest this project has produced.** With the legacy-SSE rule reversed in the
engine — zeroing where it must preserve, the ~135-call-site bug running backwards — **the
pre-existing suite reported 489 passed, 0 failed.** Completely green under a real bug. With the new
cases: 4 fail, and only those. Three more injections, each restored from a `cp -p` copy: VEX.128
preserving instead of zeroing took the suite from 56 red to **78**, and the 22 new reds are exactly
what was widened; `execute_vex_binop` writing `src1` before reading `src2` (the `XADD` shape) left the
suite at **501 passed, 0 failed** while the new test failed 4 of 5 rows; an `op(x,x)` identity
shortcut left 501 passing and failed **one** thing in 502 tests, `vsubps xmm0,xmm0,xmm0`.

**The instrument caught its own first bug.** Filtering written registers on `XMM0..=XMM31` found
*zero* VEX cases, because iced reports a VEX.128 write as touching `YMM0`. The decoder already
modelled the rule the harness did not.

**Two ratchets, both derived rather than declared.** `upper_half.rs` refuses an uncompared VEX.128
write or an untransferred 256-bit destination, with exactly three structural exemptions
(`case.mode32`, `case.faults`, the legacy class) and **none covering a VEX case**.
`legacy_sse_wide.rs::every_legacy_write_family_has_a_representative` scans the engine sources for
`write_xmm_legacy` and fails on a file with no representative, with a 16-file floor so a rename
cannot make it vacuous.

**Verified at merge by a fifth probe, of the ratchet rather than the engine**: `vex_int` put back to
its pre-task-101 form, returning all 113 cases to narrow. `upper_half.rs` refuses by name —
`vpsubw xmm dst=src2: … this case does not compare them` — and the message names the historical bug
it exists to prevent.

### `MXCSR` is the first finding that needs engine work, not harness work

Stated precisely, because the first relay of it was too broad. The harness *does* read `mxcsr` back —
in the stub round-trip (`out.mxcsr == input.mxcsr` for a `NOP`) and through `MXCSR_MODE` for the
rounding mode. What is neither produced nor compared is the **sticky exception flags, bits 0-5**:
all four assignments to `cpu.mxcsr` in the engine are restores (`LDMXCSR`, `XRSTOR`, `FXRSTOR`), so
no arithmetic instruction ever sets `PE`/`OE`/`ZE`. Measured on the host with `asm!`, those bits move
as the architecture says. So turning the comparison on today would go red on nearly every FP draw.
**The harness half is three lines; the engine half is the work.** Queued as its own item.

### The second output every FP instruction has, and the engine never produced it — 2026-09-12

Task 102, acting on task 101's one finding that could not be closed in the harness. Every SSE and AVX
floating-point instruction has an output besides its register: the bits it ORs into `MXCSR[5:0]`.
**The engine set none of them** — all four assignments to `cpu.mxcsr` were restores — so there was
nothing for the oracle to compare, and it did not compare them.

**The engine half.** `remu64/src/engine/instructions/fp_exceptions.rs` derives all six from the
operands in **exact integer arithmetic**: decompose to `(-1)^s · m · 2^e`, compute the exact result in
a `u128` plus a sticky bit (product whole, add/sub aligned, divide long-divided with 64 spare bits,
sqrt through `u128::isqrt`), then ask three questions of it — representable exactly gives `PE`, and
rounding to the format's precision with an **unbounded** exponent and seeing where the top bit lands
gives `OE`/`UE`. That last is "tininess after rounding", and it is why `MULSD MIN_POSITIVE, 0.5` —
tiny but exact — correctly raises nothing. Wired into all 40 scalar and packed add/sub/mul/div/sqrt
handlers, SSE and VEX, both precisions, in safe Rust with `#![forbid(unsafe_code)]` intact.
`engine.rs` lost `packed_float_operation`, a fourth copy of `map_packed`, on the way.

**The harness half was three lines**, as predicted: `remu.rs` reads `cpu.mxcsr` back and `compare`
checks bits 0-5.

**The silicon corrected a reading of the SDM.** The first draft returned `DE | ZE` for a subnormal
numerator divided by zero, which is what the exception-priority list says if you read it alone. The
hardware reports **`ZE` on its own**: a division by zero does not perform the division, so the
denormal operand is never examined — the same way a NaN operand's presence suppresses it. The oracle
found it on the third draw of `DIVPS` and then on six more divide forms in the same run. Every other
rule was right first time across **~1.09 million compared executions**.

**Verified at merge by restoring exactly that refuted rule**: `hardware=ZE remu64=DE|ZE`, on the same
third draw of `DIVPS`, plus `divpd` at iteration 10 showing `IE|ZE` against `IE|DE|ZE`.

**Another instrument that could not fail, found by the wave's own injection discipline.** Its third
injection — replacing "OR into `MXCSR`" with "assign" — **survived the entire 506-test suite**,
because no case ran two flag-raising instructions in sequence, so nothing could observe stickiness at
all. Two new `floats.rs` cases close it (`divsd then addsd` among them) and the injection is now
caught at iteration 0. That is the same shape as tasks 99-101: the property was not tested because
nothing in the roster could express it.

**The boundary is written down, and the registry defaults the safe way.** 3,386 distinct cases now
compare bits 0-5, reaching 39 flag combinations and all six bits; 807 decline, every one covered by
eight recorded rules in `mxcsr_sticky.rs` — CMP/COMIS (247), FMA (239, out of scope), CVT (183, scope
item 3, not reached), ROUND (65), MIN/MAX (32), HADD/ADDSUB (24 — the nearest thing left undone),
RCP/RSQRT (10), DP (7). **Unlike `exclusions.rs` and `upper_half.rs`, this registry defaults to
comparing**, so an unmodelled instruction added later goes red rather than quiet. x87's own status
word, the FMA families, and the string and crypto instructions are named out of scope in the report.
**Nothing was excluded for needing host FPU state** — the brief forbade reading it, and no case
turned out to require it.

### The three exclusions that said they were unfinished, closed — 2026-09-12

Task 103, taking the three rules in `mxcsr_sticky.rs` whose own `reason:` fields said they were
unfinished rather than hard. The registry was the specification; the wave shrank it.

| | before | after |
|---|---|---|
| cases comparing `MXCSR[5:0]` | 3,388 | **3,627** |
| cases declining | 807 | **568** |
| rules in the registry | 8 | **5** |

`+239` decomposes exactly as `183 (CVT) + 24 (HADD family) + 32 (MIN/MAX)`, counted by an inventory
pass rather than by hand. The five that remain are exactly the five the brief said to leave alone,
and the wave reports believing none of their arguments wrong.

**The host corrected four of seventy-six predictions**, and the most valuable is counterintuitive:
**for float-to-integer, `IE` *replaces* `PE` rather than joining it.** `CVTSD2SI eax, 2147483647.5`
is both inexact and out of range, and the hardware reports `IE` alone — the opposite of the
`OE`/`UE`-imply-`PE` rule that holds everywhere else in `fp_exceptions.rs`. Three more: float-to-int
raises **no `DE` at all** while every other direction does; `CVTSD2SS` of `2^-140` raises nothing,
because it is tiny at single precision but exactly a subnormal single; and `MIN`/`MAX` **do** raise
`DE`, which the registry's own reason had not mentioned.

**Verified at merge against exactly that finding.** Injecting the intuitive rule — `IE | PE` when the
out-of-range value was also inexact — diverges on **18 instructions**: `hardware=IE remu64=IE|PE`,
first at iteration 1 of `vcvtps2dq`. The plausible answer anyone reasoning rather than measuring
would write is now caught.

**And the brief's "prove it if one helper covers all three" was answered rather than assumed**: two
of the three conversion directions share `result_flags`; float-to-integer cannot, for the first two
host findings above.

**Two errors of the wave's own, both on the record.** An `asm!` probe using `lateout("rax")` crashed
with `STATUS_ACCESS_VIOLATION` — the compiler may place an *input* pointer in `rax`, and `out("rax")`
is the correct constraint. And one of its own new unit tests was wrong: it widened a subnormal single
to `f64` before asking about denormality, where the engine was right and the test was wrong about its
own example. One existing assertion was **inverted rather than deleted**, its example moved from
`MAXSD` (now implemented) to `DPPS`, with the reason written beside it.

`float_to_int` in `instructions/mod.rs` is gone — a wrapper with no callers left once the conversions
stopped discarding the flag it hid.

**Left for the next wave, as an observation and not a disagreement**: `ROUND`'s recorded reason says
its `imm8[2]`/`imm8[3]` interaction is "a second interaction nobody has measured the flags under",
and the `probe128!` macro this wave added makes that measurement one line. The rule is still
genuinely immediate-dependent, so it is not a wiring job.

### The `MXCSR` line is finished, and the last seventeen cases are a boundary rather than a debt — 2026-09-12

Task 104 closed the three determinate families left in the registry.

| | before | after |
|---|---|---|
| cases comparing `MXCSR[5:0]` | 3,629 | **4,196** |
| declining | 568 | **17** |
| rules in the registry | 5 | **2** |

The seventeen are exactly `DP` (7) and `RCP`/`RSQRT` (10). **That pair is permanent**: the SDM leaves
the order of `DP`'s intermediate additions unspecified, so which of them round — and therefore `PE` —
is not an architectural fact, and the reciprocal approximations have no specified value at all.
Measuring either would pin *this* CPU rather than the architecture.

**Four rules written from the SDM came back different from the host.** The set of `CMP*` predicates
that signal on a quiet NaN is not a list but **the parity `imm8[0] ^ imm8[1] ^ imm8[4]`** — and it is
written as that parity, because a sixteen-entry list is sixteen chances to mistype a row. `FMA`'s
two-step derivation is wrong in **both** directions: `max*2 + -max` raises nothing where the union
would raise, and `(1+e)*(1+e) + -2^-104` raises nothing where it would too. `ROUND` raises **no `DE`**
at all, and its `PE` is mode-independent, so `imm8[2]` never enters it — 128 grid rows say so.
`UCOMISD qnan, subnormal` raises **nothing**: a NaN that signals nothing still suppresses the
denormal operand beside it.

**A fourth injection survived the whole suite, and for the fourth time the cause was a roster that
could not express the property.** "`ROUND` ignores `imm8[3]`" passed all 507 tests because
`packed_sse41_round` ran `imm8` 0-3 only — a bit that changes no register and only a flag was
unreachable. The roster now runs `(0..4).chain(8..12)`, sixteen new cases, and the injection goes red.

**Two engine bugs the oracle caught mid-flight**: `is_integral`'s 128-place guard was backwards, so
every double below about `2^-75` counted as a whole number (99 `roundpd` draws red); and `OE`/`UE`
are mode-dependent while the shared helper decides them under round-to-nearest — correct for every
other family, whose values are RNE regardless of guest mode, but not for `FMA`, whose values are
mode-correct (96 draws red across `rc=up`/`down`/`zero`). A third was caught at first wiring:
`set_comparison_flags`'s `_unordered_on_nan` was being passed `true` by the *U* forms, the opposite of
"signals on a quiet NaN"; it is now `quiet_nan_signals`.

**Verified at merge by removing the suppression itself**: with a NaN no longer hiding the denormal
beside it, five instructions diverge, `vucomiss` reading `hardware=- remu64=DE`.

**The line as a whole.** Four waves — 101 found it, 102 built the machinery, 103 and 104 finished it.
From an output the engine did not produce at all to 4,196 cases comparing all six bits, with the
boundary written down and defaulting to *comparing*, so an unmodelled instruction added later goes
red rather than quiet.

### P4.2, and a measurement taken twice because the first machine was not the machine — 2026-09-12

Task 105 closed the last plan row with a number behind it, and **corrected the row's premise on the
way**: P4.2 named `exec_check` (6.19 ns) as "the line it should move". `exec_check` is
`MemoryTrait::permissions`, the lookup behind `check_executable` — **there is no register in it**, and
it did not move (5.99 → 6.08). The row had taken the largest component in a profile and attached the
nearest open change to it. The shape the row asked for was nevertheless right, for a reason the row
did not give.

**What actually cost the time, from the assembly.** `convert_register` was 147 `Ok(Register::X)` arms
plus a `String`-building error arm returning `Result<Register>`, monomorphised per `Engine`. Three
consequences, paid at each of ~460 call sites: the `String` branch forces an unwind frame — **96
bytes of SEH prologue and epilogue on every call, including the overwhelming majority that cannot
fail**; `Result<Register>` is **32 bytes** because `EmulatorError::UnmappedMemory` is, so a conversion
that does not fail still writes the size of an error it never returns; and the whole thing was far
too large to inline, so each site paid a real `call` and an indirect jump through a 180-entry table.

The split is `map_iced_register`, a `const fn` returning `Option<Register>` **whose every arm and
whose default are constants** — which is the condition under which LLVM emits a *data* table rather
than a jump table: 256 bytes of `.rdata`, five instructions, no stack frame — plus a `#[cold]`
`#[inline(never)]` error builder. Five instructions is small enough to inline everywhere, so the call
disappears.

`hot_loop` 47.67 → **43.71 ns (1.09×)**, `straight_line` 51.59 → 46.45 (1.11×), `cold_line` unmoved,
and `decode`/`fetch`/`exec_check` within 1.5 % — the control that puts the win in the engine rather
than in the host. Three of four ratios moved, all upward, all because the denominator shrank;
`perf.recorded` moved with them and **no band widened**.

**The regression is named**: `inst_bytes_buf` is **7.4 % worse**, on a workload with no register in
it, and the two arms' distributions do not overlap (2.49–2.64 against 2.67–2.87). Code layout in the
shared bench binary. Recorded rather than averaged away.

### The machine was not idle, and the reason was the controller's own orphan

The wave reported the bench refusing its first run outright and the *baseline* arm failing
`cold_vs_hot` twice before anything had been changed, and named a runaway `python3.exe` holding a core
all day. **Its PID was wrong and the phenomenon was right.** The process it named (24140, the
`hookify` `userpromptsubmit.py` hook) had *zero* CPU. The actual thief was PID 25060 —
`python3.exe -`, reading a script from **stdin**, parented by a `bash.exe -c` from this session's own
shell snapshot. **It was one of the controller's heredocs, started 08:39, holding 11 hours of CPU.**
The standing constraint it violated is written down: *never write a bare `python - <<EOF` with an
empty body — it reads stdin forever.*

Killed, and then the whole bench was **re-run on a genuinely idle machine**: every absolute figure
reproduced within 0.9 % (`hot_loop` 43.69 against the recorded 43.71) and all four ratios sat inside
their bands. So the 1.09× is real and not an artefact of a quieter second run — which is exactly the
outcome the brief named as unacceptable, checked rather than assumed.

**Open, with a measurement owed**: `map_iced_register` is still an out-of-line `call`, because LLVM's
inliner prices the switch before the pass that collapses it into a table. `#[inline(always)]` is the
obvious next probe and is written up rather than guessed at.

### Sampling the encoding space works, and the first thing it found was itself — 2026-09-12

Task 106 built the one instrument in this tree that does not begin with a list.
`differential/encoding_fuzz.rs` draws bytes, decodes them, and runs them on the host and in remu64
from identical state. **24,000 draws in ~1.4 s**: uniform stream **87.7 % decoded, 58.2 % reached a
two-sided comparison**; a shaped prefix/REX/map-seeded stream 43.5 % / 19.3 %, which is what buys the
VEX and three-byte maps. **326 distinct mnemonics compared** at the default budget, ~645 at a million.
It is a gate step rather than a separate command, because 1.4 s is cheap enough that making it a
`cargo xtask` verb would only mean it never ran.

The yield is high because the sampler **aims** drawn memory operands into the shared page by
rewriting the input state — handed identically to both engines — and then refuses anything whose
accesses it cannot prove are inside the window.

**Four defects it found in itself, each now a rule with its measurement.** RIP-relative `LEA` reached
both engines because `used_memory()` has no entry for it. `BTS [mem], r32` read outside the window,
because a register bit offset addresses anywhere. `SAL` is a distinct iced mnemonic, so the
count-dependent `CF` narrowing had been missing every `/6` encoding. And a sampled **`LFS`
permanently changed the test process's `FS` selector** (0x53 → 0x52), after which every `PUSH FS`
reported a false divergence — the census exemption covers `MOV Sreg` and `POP Sreg`, and
`LFS`/`LGS`/`LSS`/`LDS`/`LES` are a third spelling no list had. **`GS` would not have been
survivable.**

**Three divergences in the engine, reported and deliberately not fixed**, across 5,000,000 draws over
five seeds — exactly three classes, no panics, nothing unexplained:

1. **The address-size override is not applied in 64-bit mode** (~66 per 24k draws), already
   documented in `Engine::effective_address`'s own doc comment and open as `dual-architecture.md`
   task 4B.2. Two symptoms: `UnmappedMemory` above 4 GiB, and a register divergence for `LEA`, which
   returns the address.
2. **`LDMXCSR` masks a reserved `MXCSR` the hardware `#GP`s on** (~1 in 25k). `mxcsr_mask_test.rs`
   documents the masking and never claims the engine faults.
3. **The dot products' NaN propagation** (~13 in 5M) — with a **new sub-finding**: `sse_conversion.rs`
   argues `DPPD` *is* pinned and that this silicon agrees, and `dppd xmm4,xmm1,7Ah` at
   `REMU64_DIFF_SEED=7` is a draw where it does not. remu64 returns `Temp1`'s NaN per the SDM; the
   host returns `Temp2`'s.

Each lives in a `KNOWN_FINDINGS` table whose `reason` a unit test requires to **name a `.rs` or `.md`
file in-tree** — a pointer at an existing argument rather than a new exception. **A finding matching
none of them fails the run.**

**Verified at merge by probing exactly that gate property**, with a defect the table does not name:
`SF` inverted for 8-bit operands only, so most of the space is untouched and the sampler has to reach
the narrow case. It reported **more than a thousand unclassified findings and failed**, in 1.5 s.

Ratchets: `DECODED_FLOOR` 14,000, `COMPARED_FLOOR` 1,400 (the one that matters), `MNEMONIC_FLOOR` 90,
panics zero, **unclassified findings zero**. Known-class reach is asserted only for entries measured
to fire at the default budget; the rare ones print a note, so the ratchet is not flaky.

**The instrument and the fixes it motivates were deliberately not written by the same pass.** The
three divergences are the next wave's, with their own brief.

### `-j 4` was the right number for the wrong reason, and the survivor rate was never the driver — 2026-09-13

Task 107 was dispatched because two forecasts had missed from a borrowed constant (task 97 used a
parallel efficiency of 2.18×; task 99 measured 1.39× and overran by 2×), and because the flag they
were forecasting around carried a **disk** argument on a host nobody had counted the cores of. About
twenty-five engine files are still unswept, so anything that moves this moves twenty-five runs.

**The number survives; the reason did not.** One fixed 16-mutant shard of `arithmetic.rs`
(`--sharding round-robin --shard 3/14`) was run at `-j 1`, `4` and `8`. Every run reproduced the same
sixteen verdicts and **produced no timeout anywhere** — which is the part that made this a correctness
task rather than a tuning one, because a timeout in a sweep is a wrong verdict, not slowness. Paired
on the twelve mutants warm in all three runs: 179 s at `-j 1`, 354 s at `-j 4`, 788 s at `-j 8`, so
throughput goes 1.00× → 2.03× → **1.82×**. Eight jobs are about 10 % slower than four. Raising it
does not trade correctness for speed; it loses both.

**Which resource binds.** Not memory — peak commit 67 GB against a 142.8 GB limit, 22 GB of RAM free
throughout, so the `STATUS_DLL_INIT_FAILED` failure mode is 75 GB away at these concurrencies. The
disk *is* saturated and is *not* the cap: 4 → 8 jobs moved write bandwidth 38.0 → 40.4 MB/s (+6 %)
while the queue went 2.12 → 5.08, which is a device at its service limit. Moving the build
directories to this host's idle NVMe dropped the queue to **0.02** and lifted bandwidth 42 % — and
bought **3.5 %** of wall clock, because the CPU stepped straight to 97.2 %. What actually caps it is
that **one cargo job is not one core**: `cargo test` builds with `num_cpus` codegen jobs and runs each
binary with `num_cpus` harness threads, so a single `-j 1` job already holds 63.6 % of this
8-core/16-thread host and four reach 88 %. There is no room for eight. That is a fact about the core
count, so the comment now says to re-measure rather than inherit on a different machine.

**Two traps a naive version of this would have fallen into**, both named with their numbers.
`--gitignore=true` gives each build directory no `target/`, so a run pays `j − 1` cold builds — 3 of
16 at `-j 4` but **7 of 16 at `-j 8`**, against 3 of 221 and 7 of 221 on the real file; raw shard wall
clocks are therefore biased *against* high `-j`, and `-j 8` was re-run at 32 mutants to reach steady
state (it does not improve: 854, 852, 859 s by position). And `Σdurations / wall` is ≈ `j` by
construction, which is how task 97 got a meaningless 2.18×.

**The forecasting rule replaces the constant, and the record now carries the check.** Measured, a
survivor costs 1.10–1.27× a late-caught mutant, not the 2.67× task 99 assumed; the real driver is
whether the suite fails before reaching `differential`, which is a step function (13–38 s before it,
210–490 s at or after). So: run a 16-mutant shard first (~30 min), then
`wall ≈ baseline + cold + (N/j − 1) × warm`.

**Checked at merge against six sweeps task 107 never touched** — the blocks already in
`mutants.recorded`, which is a stronger test of the survivor-rate claim than the shard was, because
they span 1.8 % to 51.5 %. Wall clock over mutant count against survivor rate gives Pearson
**r = −0.59**, where task 99's model requires a strong positive: `cpu.rs`, with half its mutants
surviving, is the **cheapest** file per mutant in the table (50.0 s) and `arithmetic.rs`, at 6.8 %, is
the dearest (94.8 s). What a mutant costs is a property of the file's build and suite, not of its
verdict. The same finding from the other side: a flat per-mutant transfer from `arithmetic.rs` to
`bitwise.rs` — a 2.4× difference in survivor rate — predicts 15.24 h against 14.97 h measured, **+1.8 %**.
That table and its bound now live in the record's header, where somebody reads it before spending a
night.

**Two incidental findings, reported and not acted on.** `mutants.recorded` is stale in two blocks:
`arithmetic.rs:183:39` is now caught in all five runs, and 7 of the 8 recorded `cpu.rs` survivors in
the shard are now caught, because `6728f21` closed 234 of 272. That is not a gate failure — the file
says so itself — but it means `cpu.rs` could **not** serve as the high-survivor control, and that
prediction is left untested rather than assumed. And **rayon is not in the dependency tree at all**
(0 entries in `Cargo.lock`), so `RAYON_NUM_THREADS` is a no-op here.

**One defect fixed in the record while merging.** Its header argued that the strict-mode variable list
is named rather than copied out because a copy "would have been wrong within a week" — and then copied
the *count*, which said twenty-two while `ORACLE_STRICT_ENV` held twenty-nine. The sentence now
records that rather than patching the number, since a copied count ages exactly the way the sentence
says a copied list does. Verified by two injections, restored from a `cp -p` copy: a survivor stripped
of its `reason:` goes red naming the line and the identity, and a `file:` header commented out goes
red even though the filename still appears in the new prose table — so prose cannot fake coverage.

### One of the sampler's three divergences was a bug, and the other two are now argued — 2026-09-13

Task 108 acted on the three classes task 106 reported and deliberately did not fix. **They were not
three bugs, and the main risk in the wave was treating them as three bugs.**

**1. The address-size override — a bug, fixed in both bitnesses (`dual-architecture.md` 4B.2).**
`engine::address_size_bits(inst, mode)` now derives the wrap width from the register class of
`memory_base()`/`memory_index()`, falling back to `code_size()` only for a displacement-only
operand — where iced has already applied the address size to the displacement itself, which is
measured rather than assumed and is a named case. Wired into `Engine::effective_address` **and into
the VSIB gather path**, which carried a private copy under a doc comment saying it "mirrors
`effective_address`" — and it did, defect included. **4B.3 rode with it**: `XLAT` needed no special
case, because iced describes `Xlat_m8` as memory with `base = (R|E)BX` and `index = AL` at scale 1,
so the handler became one `calculate_memory_address` call and gained the base width, the wrap and
the segment prefix at once.

The proof is two-sided. `remu64/tests/address_size_override_test.rs` is ten named cases saying what
the rule is; `differential/encoding_fuzz.rs` is the processor saying the engine now agrees. **The
sixty-six refusals a default run produced for this class became sixty-six agreements** — the "host
ran it, remu64 REFUSED" row went to zero, agreements rose by exactly 4 uniform and 62 shaped, and
compared mnemonics went 326 → 334. At 2,000,000 draws: 0 unclassified findings, so closing the class
exposed no second class hiding behind it. Five injections, each restored from a `cp -p` copy: the
32-bit arm, the 16-bit arm, the fallback, the `XLAT` handler and the gather call site all go red on
the cases meant to catch them, and re-breaking the 32-bit arm makes the sampler report **66
unclassified findings** rather than an allowlisted class — which is what deleting the
`KNOWN_FINDINGS` entry bought.

**2. `LDMXCSR`'s reserved `MXCSR` — re-examined and reaffirmed, with the condition written down.**
The behaviour is unchanged and no test inverted. What the re-examination settled is *why* masking is
safe and exactly when it stops being: `MXCSR_MASK` is `0x0000_FFFF` **measured on this host**, so the
bits masking drops are `MXCSR[31:16]`, reserved on every x86 part and controlling nothing — a
guest can even see the drop by reading `STMXCSR` back. On a part reporting the SDM's P6-era
`0x0000_FFBF` the dropped bit would be `DAZ`, and masking would silently stop flushing denormals,
which is a wrong number rather than a dropped decoration. So the decision is conditional on a
measurement that already has a test: if `what_the_engine_reports_is_what_this_host_reports` goes red,
whoever narrows the constant must flip `LDMXCSR` and `FXRSTOR` to `#GP` in the same commit, and the
two tests that pin the behaviour **invert rather than disappear**. That paragraph now lives on
`xrstor_mxcsr` beside the asymmetry it qualifies, and the sampler's entry points at it.

**3. The dot products — the SDM settles it, as *unspecified*.** Both the `DPPS` and `DPPD` entries
say the NaN forwarding rules of Vol. 1 table 4-7 "do not cover horizontal prioritization of NaNs",
that horizontal propagation and positioning "is implementation dependent", and that the only promise
is that at least one NaN reaches the destination. The intermediate adds are that horizontal step, so
two answers can both be right and there is nothing to fix. **The sub-finding was a real defect and it
was in the comment**: `dot_product` claimed `DPPD` was the pinned member of the family and that this
silicon agreed. Reproduced directly — `dppd xmm4,xmm1,7Ah` gives `0x7fff…ff` on the host and
`0x7fff…fe` in remu64, `Temp2`'s payload against `Temp1`'s — both halves were wrong. The comment now
separates the vertical multiplies (pinned, and the earlier `sse_binary` fix stands) from the
horizontal adds (not pinned, for both mnemonics), and carries the citation and the reproduction. **No
engine change**: adjusting the tree to match this host would be picking one permitted answer because
this machine picked it.

**One ratchet was redesigned rather than lost.** `KnownFinding::reached_by_a_default_run` was a bool
that exactly one entry set — the address-size class. Deleting that entry would have left the
assertion loop iterating over nothing: a ratchet that cannot fail. It is now
`hits_per_million`, a measured rate, and the budget decides: above an expectation of 20 hits
(`REACH_IS_A_RATCHET_ABOVE`, where a miss is `e^-20`) a zero is asserted, below it a zero is printed
with the budget that would make it a ratchet. Each rate is the **lowest** of the runs that measured
it. The `LDMXCSR` entry is therefore a live ratchet from ~1.05M draws upward, verified by a
2,000,000-draw run that reached it 67 times.

`isa_surface.expected` did not move (md5 `2316aac3de90734130e1e578f938adf9`). No dependency added, no
floor lowered; `COMPARED_FLOOR` and `MNEMONIC_FLOOR` were left where they are and the +66 is reported
instead, because those floors are set at roughly a seventh of the measurement to catch collapse, and
moving them to a high-water mark would be a different policy rather than the same one with a new
number.

**Verified at merge by probing the one thing the wave left showing only that it passes.** The five
injections above all break the *engine*, and the wave's check on the redesigned ratchet was a
2,000,000-draw run that reached `LDMXCSR` 67 times — evidence it fires, not evidence it can fail. The
controller's two injections went at the classifier instead.

The first broke the predicate: `ldmxcsr_accepts_what_the_hardware_refuses` was made to expect fault
code `0xC000_0006` instead of `0xC000_0005`, so the class could never be recognised. It went red in
124 s — **but through the unclassified-findings assertion, `67 divergence(s) no KNOWN_FINDINGS entry
claims`, which sits earlier in the function**. So a predicate that stops matching is caught by a
strictly stronger check, and the reach ratchet was still untested.

The second injection is the one that reaches it: a `Refusal` that refuses `LDMXCSR` outright, so the
class stops **occurring** rather than stops being recognised. Nothing is then misclassified — the run
printed `findings nobody has written down: 0` — and the reach ratchet was the only thing that could
notice. It did, naming the entry and its arithmetic: *"no sample matched the known finding 'LDMXCSR
masks a reserved MXCSR the hardware refuses', which this run's 2000000 draws expect to reach about 38
times at its measured rate of 19 per million."* Both restored from a `cp -p` copy, md5-verified
identical to the worktree's.

**What that pins, and what it does not.** The ratchet works and the two checks divide the space
cleanly: mis-recognition is caught by the strong check at any budget, non-occurrence only by the reach
ratchet and only above its expectation threshold. At the gate's default 24,000 draws **neither entry
is armed** — `LDMXCSR` expects 0.46 hits and the dot products 0.036 — so this is a deep-run ratchet
rather than a gate step, and the file says so in the constant's own doc comment rather than leaving it
to be discovered. Arming it in the gate would mean a budget forty-four times the current one for the
cheaper of the two entries.

### Building for this host buys 2.5%, `native` buys less than nothing, and neither changes an answer — 2026-09-13

Task 109 answered the AVX2 question as two questions, and the second one was the reason to ask.

**It helps, a little, and the reason is not the one everybody assumes.** Three arms alternated at the
invocation level over **33 rounds** — generic, `+avx2,+fma`, `target-cpu=native` — with the starting
arm rotated. A global-minimum estimator had to be abandoned and that is itself a finding: the
**baseline arm's own `hot_loop` ranged 42.73–46.13 ns across the session, 8.0 % on one binary**, which
is larger than the effect. So the tables are within-round paired ratios with a sign test beside each
median. `+avx2,+fma` gives **2.4 % on `hot_loop` (16/18 rounds), 2.8 % on `straight_line` (15/18),
1.7 % on `decode` (15/18)**, and nothing outside noise on the other four, which behave like the
control group they are. **The gain is not the packed handlers being autovectorised**: `hot_loop` is
`inc rax; inc rbx; jmp -8` — no lane, no memory operand, no float — and it moved most. It is global
codegen: three-operand VEX forms for scalar work, wider inlined `memcpy`.

**`target-cpu=native` is the flag people actually reach for and it is worse than doing nothing here.**
Over 20 paired rounds it won 4 of 20 on `straight_line` — **2 % slower** — and was a coin on
`hot_loop`. `rustc --print cfg -C target-cpu=native` on this part enables **fifteen AVX-512 subsets**,
the family remu64 refuses to *emulate* by feature, and pays for them in frequency.

**It changes no answer, and that was checked rather than assumed.** The gate is green under both flag
sets with **identical tree digests** and the same 2594 passing tests as the generic build;
`isa_surface.expected` byte-identical. And because 320 draws is a small haystack for a contracted
multiply-add, the oracle was additionally run at `REMU64_DIFF_ITERS=20000` — 62× the gate default —
under each flag set with the strict variables set: 516 cases, zero failures. The brief named a red
gate under `+fma` as the best possible outcome; it was looked for and is not there.

**Recommendation taken: a documented opt-in in `README.md`, not `.cargo/config.toml`.** 2.5 % is
smaller than any single measurement of it, and a `+avx2` binary dies with `#UD` at whatever point LLVM
put the first wide instruction — not at load — which is the same hazard as advertising a CPUID family
before implementing it, one level down. **One correction to the brief's own framing, because it
changes who is exposed**: Cargo reads config from the invoking directory and `$CARGO_HOME`, never from
a dependency's `.cargo/config.toml`, so such a flag would not reach downstream consumers of `remu64` —
it would reach everyone building *inside this repo*, contributors and CI and the gate included. A
smaller blast radius than the brief claimed, and still the wrong trade.

**Two prose facts corrected at merge, both instances of one class.** `README.md` said the gate sets
"**28**: 18 `REMU64_REQUIRE_*` and 10" **in the same sentence that says "do not hand-count it here"**,
while `ORACLE_STRICT_ENV` held 29 = 19 + 10; and it said the toolchain is "pinned to Rust 1.98.0"
while `rust-toolchain.toml` records at length why that pin was abandoned for `stable`. With
`mutants.recorded`'s "twenty-two", fixed the same day, that is **three stale prose counts in two
files, each in a sentence that names the derived authority and then copies a number out of it**. The
fixes record the defect rather than replacing the number. What is still missing is the lint: xtask
derives `ORACLE_STRICT_ENV` from the sources and has a test that says so, but nothing refuses a prose
number claiming to count something derivable — the shape task 96 built for baked indentation.

**And the bench found something it was not looking for.** Task 109's *baseline* arm — the same generic
build `perf.recorded` was taken from — put `cold_vs_hot` **8.6 % below its band in 22 of 22 believed
runs** and `modelled_share` outside in 19 of 22, with `hot_loop` sitting at its recorded cost while
everything else came in 3–11 % cheaper. All three arms fail the same two ratios, so it is not the
flags. Exactly **one commit has touched `remu64/src`** since the record was written — `a924d90`, task
108 — and everything that moved goes through memory-operand decoding, which is what that commit
rewrote. The wave changed no band and no line, and handed it over. It is task 111, and it is next
rather than queued because one candidate commit is the cheapest this will ever be to chase.

### The drift was the commit, the parent proves it, and the gate now refuses to let the question go unasked — 2026-09-13

Task 109's bench found two of the four gated ratios outside their bands in its **baseline** arm, and
handed it over rather than touching a band. Task 111 chased it while there was still exactly one
candidate: `perf.recorded` was written by `bb11e4a` (task 105), and only `a924d90` (task 108) had
touched `remu64/src` since.

**It reproduced on the first run and never stopped.** Sixteen believed runs of the tip put
`cold_vs_hot` at 1.6826, −8.1 %, outside its band in **15 of 16**, against task 109's −8.6 % in 22 of
22 — two independent sessions agreeing.

**The attribution is paired, and it has a null control**, which is the part that makes it an argument
rather than a correlation. `a924d90` ÷ `59a9830`, 16 paired rounds out of 26 (78 invocations, 53
believed, **25 refused by the idle check and discarded**): `hot_loop` **1.0495, slower in 14 of 16**;
`straight_line` 1.0291; `cold_line` 0.9709 — *faster* in 12 of 16; `inst_bytes_buf` 0.9314, faster in
14. `decode`/`fetch`/`exec_check` sat at 0.99–1.01 and split their rounds, behaving like the control
group they are. The null arm — `main` against `a924d90`, whose `.text` is **byte-identical**, 909,312
bytes and the same md5 — came out 0.986–1.023. That is what zero looks like on this host, and the
effect is several times it.

**The host is exonerated by measurement, not by argument**: `59a9830`, benched in the same session on
the same busy machine, **reproduced the old record** — seven absolutes within 2.2 %, four ratios within
1.4 %, `inst_bytes_buf` 2.77 against a recorded 2.77.

**The mechanism is code layout, and it is visible in the binary.** No bench workload has a memory
operand — they are `inc`/`jmp` loops — so `effective_address`, the function `a924d90` rewrote, is never
on their path, which is why `decode`, `fetch` and `exec_check` did not move. `.text` grew 2,560 bytes,
all of it attributable to the `address_size_bits` extraction and none to the `XLAT` rewrite; a thin
follow-up showed **both halves slow `hot_loop`, including the one that adds no bytes**. So it is not
the size, it is that the bytes moved.

**The record moved and not one band did.** `measured:`, all seven `absolute:` and all four `ratio:`
centres were re-taken as the median of 18 believed runs; every `+/- N%` is byte-identical. The band
rule applied to this session's data would have asked for **10/13/8/7 % — wider than what is recorded**,
because two foreign processes each held a core; that was written down and nothing was widened.

**Verified at merge on a machine that was actually quiet.** The controller's first attempt was
**refused by the harness** — spreads of 48–212 %, because the bench was started moments after a
compile — and refusing it is the harness working, so nothing was read from it. Re-run after the machine
settled to ~0.3 of 16 cores: all seven absolutes within **2.6 %** of the new record and all four ratios
inside their unchanged bands, `ok — 4 ratios inside their recorded bands`. An independent session, on a
quiet host, agreeing with a record taken on a busy one, is the strongest thing that could be said for
the paired method that produced it.

**The check that was missing is built rather than described.** `engine-digest:` — FNV-1a over
`remu64/src/**.rs` with comment-only and blank lines stripped — plus
`the_performance_record_describes_the_engine_that_is_checked_in`, a gate step costing milliseconds
that needs no idle host. **It cannot say whether a number moved, only that nobody asked**, which is
exactly the right ambition: the parser refuses a record without the line, a `files > 20` guard stops a
walk that found nothing from proving something, and the failure message prints the line to paste,
because this project has shipped a fix-it message naming a method nobody could reach. It would have
caught this — `59a9830` digests `31612bd880da0e31`, `a924d90` `ee6c0e5152506fab`.

**Probed at merge on the real tree rather than in the scratch directory the wave's own unit test
uses**, so the wiring is what was tested and not the function. A single line of real code added to
`comparison.rs` goes red naming both digests and the line to paste; a `///` doc comment and a bare `//`
line leave it green. That second half is the design claim — if it were false, every documentation wave
would demand an idle machine and the check would be switched off within a week.

**`memory.rs` was seven sites, not one.** Task 108 reported `map()` panicking `attempt to add with
overflow`; it is `map`/`unmap`/`protect` on both backings. `region_end()` returns `InvalidArgument`,
and the doc comment names the **release** build as the worse case — there the sum wrapped silently and
produced a region whose end is below its start, so every overlap test against it answered wrongly. The
limitation it does not fix — a region ending exactly at `u64::MAX + 1` still refused — is written down
rather than slipped in.

**The prose-count lint is built, and it found a live fourth instance**: `README.ru.md` still carried
"(**28**: 18 штук `REMU64_REQUIRE_*` … 10 `RDEX_REQUIRE_*`)" and "pinned to Rust 1.98.0". Getting it
quiet took three passes against real false positives — `ORACLE_STRICT_ENV`'s own `"1"`, a table cell
reading "sets all ten. |", "89.1% |", "the half of 5.6 that…" — and what it still cannot see is written
down for whoever widens it.

**And a second runaway of a class this project has now paid for twice.** `python3.exe` PID 6000 — a
bare `python3 - <<'EOF'` with an empty body, reading stdin forever — had burned **6,325 seconds of CPU
since 09:07**, 98 % of a core, producing nothing. It was not this session's, and task 111 declined to
kill it and said so; the controller measured it and killed it. The standing rule against writing that
heredoc exists because the first one cost eleven hours of contaminated measurements. This one cost a
wave's worth of refused runs — 25 of 78 — which is the harness paying for it instead of the numbers.

### The scope was 22.3% of the engine and nothing could say so; now the record accounts for all 39 files — 2026-09-13

`MUTANTS_SCOPE` is a curated list with a real argument on every entry, and that was never the defect.
The defect was one level up: **all three xtask checks compared the record against the list, and nothing
compared the list against the tree.** So `mutants.recorded` opened by calling itself a gate rather than
a diary, showed seven files all measured, and had no vocabulary for the thirty-two it left out —
`engine.rs`, the dispatcher every instruction goes through, among them.

**The cheap instrument first, because the forecast had a ninefold error bar.** `cargo mutants --list`
builds nothing per mutant: **2.4 s for the whole workspace, 15,785 mutants**, of which `remu64/src` is
**11,280 over 39 files**. The seven in scope are **2,519 — 22.3 %**; the unswept remainder is **8,761
mutants, 109.5–231.2 hours** at the 45–95 s/mutant the seven recorded sweeps actually cost. The brief
put it at 1,560–14,071 and the answer is near the top of that. Five of the seven recorded blocks
reproduce exactly (587, 579, 528, 221, 197); two have drifted — `memory.rs` 378 against a recorded 390,
`evex.rs` 29 against 28.

**The widened check was shown red before the lines were written, which is the evidence it can fail:**

> `32 file(s) under remu64/src appear nowhere in remu64/tests/mutants.recorded. Each must be either a`
> `file: block or a not-measured: <path> -- <why it has not been measured> line, because a record that`
> `can only describe a curated list cannot say what that list leaves out: …`

98 green checks beside it, and thirty-two files the record had no way to mention. After the lines, 99
green.

**One test was inverted rather than deleted, and the argument is the sharpest thing in this wave.**
`the_record_describes_only_files_in_the_scope` became
`the_record_describes_only_files_that_exist_in_the_engine_tree`. The old one made the curated list the
authority over the measurement, and it is *why the silence was structural*: **the moment you write the
line saying `engine.rs` was never swept, the old test fails.** Its green state required the record to
say less.

**The boundary is stated with its argument rather than left where a glob landed.** `ACCOUNTED_TREE` is
`remu64/src`, because `MUTANTS` passes `--test-workspace=false` and every mutant is scored by
`remu64`'s own suite — a mutant in `rdex`, `tui`, `protocol`, `coverage` or `xtask` would face tests
that never load it and **survive by construction**. Those 4,505 further mutants are named in the
record's header instead of being silently absent, and a new test asserts the exact six workspace
members, so a seventh crate forces the question rather than inheriting an answer.

**The ranking rests on a negative result before it rests on a positive one.** Against the seven
measured survivor rates: mutant count **r = +0.38**, line count **+0.16**, mutants per line **+0.26**,
mutants per oracle-covered row **+0.07**. **Nothing size-shaped predicts yield**, which is the same
lesson the 32-bit tail taught and the reason a linear sweep was forbidden there. The signal used
instead is *where the census says no case can reach*, attributed to handler files through an exact
mnemonic → `execute_*` → file map covering 917 of 923 dispatch mnemonics with none unresolved. First is
`control_flow.rs` — 85 mutants, 2.2 h, and holder of **46 of the census's 74 CODE32 residue rows**,
by far the largest single-file share of the only gap list this project still has that is not empty.
Then `system.rs`, which the exemption list names more than any other file: the cpu.rs profile exactly —
behaviour the oracle is documented as unable to observe — and cheap enough to test the claim in one
sitting. **`avx2_integer.rs` is ranked last**, 1,015 mutants and 24 h, because it has 458 covered rows
and its swept sibling returned 3.2 %: a size ranking puts it second, the measurement puts it last.

**And the order is falsifiable on purpose.** Rows 1–7 total ~15 h so the prediction is tested in a
shift, and the report says what each outcome would mean — most usefully, that if
`instructions/mod.rs` comes back high, the same argument holding `engine.rs` at #10 has failed and
`engine.rs` moves to the front immediately. One shard was run on that 30-hour row rather than left as
an argument: **16 mutants in 23 minutes, 15 caught, 1 unviable, 0 survivors**, which rules out a
cpu.rs-like 51.5 % at better than 10,000:1 and puts the 95 % upper bound at 18.1 %. Its own constants
also say the borrowed forecast is **35 % high** for this file — 22.4 h, not 30.3.

**Verified at merge by probing the ongoing property rather than the backlog.** The wave's red was the
one-time arrears; what matters is whether the check catches the *next* file. An orphan
`remu64/src/controller_probe.rs` that no `mod` declares — the shape most likely to slip through a check
that walked the module graph instead of the filesystem — turned **both** new gates red at once, each
naming it: the accounting check by path, and yesterday's `engine-digest` reporting 39 files becoming 40
and printing the line to paste. Removed; 99 green.

**One finding left open, and it is this project's fourth rule caught in the act.**
`recheck_with_no_argument_skips_every_not_measured_file_instead_of_failing` iterates `MUTANTS_SCOPE`
and asserts only inside `if record.is_not_measured(target.path)`. Meanwhile
`every_file_in_the_scope_is_actually_measured` asserts that **no scope member is ever
`not-measured:`**. So one test guarantees the other's body never executes — and `recheck_decision`'s
`SkipNotMeasured` branch, reached only under the same condition, is dead in production too. **Two
checks whose premises contradict, and the contradiction is exactly what keeps both green forever.**
This predates task 110; what 110 changed is that thirty-two `not-measured:` entries now exist and the
scope-relative machinery still cannot see one of them, which makes it provable rather than arguable.
The fix is a design decision — drop the branch, or let `--recheck <file>` address a file outside the
scope and answer "never measured" instead of erroring — so it is task 112 rather than a merge-time
patch. Also open: four staleness sightings across `memory.rs`, `evex.rs`, `arithmetic.rs` and
`cpu.rs`, which is a re-measure rather than a note.

### The first row of the new queue: a shadowed-widest-arm idiom, one real mode-32 gap, and a sweep that can hang — 2026-09-13

Task 112 was two things: the contradictory test pair task 110 found, and the first sweep off the queue
task 110 built. **A first agent stalled at 14:34 with three hours of nothing while still marked
running** — the sweep it had launched finished at 15:07, after it went quiet, so the wake-up message
queued for a tool round that never came. Diagnosed by three independent signals rather than by the
status: transcript mtime, zero CPU in a five-second rate sample, and no file writes. Everything
expensive survived on disk — Part 1's +355/−90 and the whole 2 h 40 m outcome directory — so the
restart cost the adjudication, not the sweep.

**Part 1 took the second design: `--recheck` now addresses files outside the scope.** The surviving
test was re-pointed at `record.not_measured` (31 entries) instead of `MUTANTS_SCOPE` (0 matching), a
guard test pins that it iterates something, and `run_mutants` gained a `compared`/`skipped` count so a
pass line cannot claim a comparison that never happened. **What the inherited diff was missing was the
red**, and two injections supplied it: flipping `recheck_decision`'s condition fails the new test
(`left: Proceed / right: SkipNotMeasured`), and reproducing the pre-fix loop shape in a throwaway test
prints *"the pre-2026-09-13 loop entered its body 0 times"* — proof the old test was vacuous rather
than weak.

**`control_flow.rs`: 85 mutants, 72 caught, 8 survivors, 0 unviable, 5 timeouts, 2 h 39 m.**

**Six of the eight survivors are one idiom, and naming it is worth more than the two fixes.** The three
width helpers at the head of the file — `near_call_ret_width`, `enter_leave_width`,
`loop_counter_width` — each end in a defensive `_ => 8` wildcard **equal to their widest arm**, so the
widest arm is shadowed and **no test whatever can observe it**. Deleting `Retnq`, `Leaveq` or the
`Loop*_RCX` arms changes nothing. These are the **64-bit** arms, not the CODE32 residue the file was
ranked for; the controller's first reading said otherwise and was wrong. A fourth width added tomorrow
would be unobservable the same way, which is why the file's `because:` now teaches the idiom rather
than citing the ranking. The other three no-ops: `|`→`^` over disjoint bit sets (its observable sibling
`|`→`&` was caught), and two `write_frame_reg` arms whose callers pre-mask or whose difference is
overwritten mid-instruction by `execute_leave`'s unconditional full-width write.

**Two real gaps, both closed with the closing test shown red under a hand re-injection.**
`execute_port_io` had **six operand-width arms and five tests**: `out dx,ax` and `out imm8,ax` fell
through to the IOPL fault and never reached `on_port_out`, so a 16-bit `OUT` had quietly stopped being
routable to a device hook while every other port form passed. And `ENTER`'s display walk is the **one**
`write_frame_reg` caller whose argument is not pre-masked — the only genuine mode-32 finding of the
eight — closed by a test that reads `0x12345678` through `EBP` instead of the `0xDEADBEEF` decoy. The
six no-ops were then re-injected **simultaneously** and the whole suite stayed green at 1,716 tests
with all 29 strict variables set, which is the argument that they are unobservable rather than merely
unobserved.

**All five timeouts are genuine, and they also all fail assertions before they hang.** Every one is in
the LOOP family, and `loop_decrement_counter` returning 1 never reaches zero. Re-run alone against
`loop_test.rs`: unmutated 8 tests in 0.25 s, each mutant still running at a 150 s kill — 600×. No
survivor is hiding in the timeout column. **The brief's premise about the rate was wrong**: 5/85 is
5.9 %, exactly `memory.rs`'s 23/390; `bitwise.rs`'s 3/579 is the outlier. What the rate does mean is
practical — this file costs 900 s a mutant to re-run where others cost 400, and a controller sizing it
needs that before starting.

**The queue's signal held.** 8 of 85 is **9.4 %**, Wilson 95 % **[4.8 %, 17.5 %]**, and the lower bound
is above `packed_misc.rs`'s 3.2 % — the falsification condition task 110 wrote down is not met, so the
order stands and `system.rs` is promoted to next. Counting only real gaps it is 2.35 %, against
`arithmetic.rs`'s 2.26 % and 3.5× `packed_misc.rs`'s 0.68 % — the same ordering, though at N=85 that
measure alone would not settle it. **What the signal predicted was that survivors would appear, not
which ones**: none of the eight is a relative-branch form, and the 46 residue rows were about exactly
those.

**Second calibration point for the forecast, and it changes the error bar.** Measured baseline 301.7 s,
cold 500.7 s, warm 426.3 s, wall 9,554 s, **112.4 s per mutant**. Task 107's *model* predicts 9,554 s
to within **−1.2 %** — the model is sound. The borrowed *constant* was **17 % low** here against **35 %
high** on `engine.rs`: opposite directions, so it is noise rather than bias, and a queue forecast is
worth **±35 %** until a shard measures the file.

**Verified at merge by the property the wave did not test: whether the new block can fail.** Changing
one recorded survivor's line from `239:13` to `239:99` makes `cargo xtask mutants --recheck
control_flow` print `MUTATION RECORD MISMATCH` and name the unclaimed survivor in full. Restored from a
`cp -p` copy.

**And one thing to fix in every future brief.** The agent reported `mutants.recorded`'s md5 as
`e308ed88…` and the committed file is `42e5e318…`. Both are right: the worktree's copy has **CRLF** and
the repository's has LF, and the contents are identical after normalisation. The md5 these briefs quote
as a do-not-touch constant is **line-ending-dependent**, so it must be taken from the main checkout,
never from a worktree.

---

## Task 113 — the 4B cluster: four rows, four closed, and two were bigger than the row said

Four confirmed defects in 32- and 16-bit mode, done in order, each able to stop on its own.
`dual-architecture.md` 4B.4, 4B.6 and 4B.7 are closed; 4B.5 is split, with the `SYSCALL` half closed
and the `SYSENTER` half left open because it is a decision about acquiring an MSR model and not an
implementation. **No premise was false**, which the brief had ranked as an equally good outcome.

**Two of the four were bigger than the row said, in the same shape, and it is the shape the brief told
the agent to look for.** 4B.4 named three advances plus the RIP write; there were **five** — the
three, the fetch loop's running address, and one line below it a `page_end = page_start + PS` that is
2^64 on the last page of the address space and panics a debug build. 4B.7 named "the stack handlers";
there were **eleven** writers of the stack pointer, ten of them wrong, with `LEAVE`'s first half the
one that was right — and two of the eleven, `PUSHF` and `POPF`, carried the *opposite* half of the
defect, consulting `stack_width()` nowhere so that `SP` did not wrap either. Task 111's `memory.rs`
one-site-turned-out-to-be-seven is now three for three.

**What each decision turned on.** 4B.5's refusal is `FaultsInUserMode` rather than
`UnsupportedInstruction` because the latter is offered to `on_invalid`, so a hook could "handle" a
32-bit `SYSCALL` and carry on — the defect again with a hook in it; the case that proves the choice
answers `Handled` from `on_invalid` and would go green on the wrong variant. `CPUID.80000001H:EDX[11]`
is now the one bit in `cpuid_default` that reads the engine mode, because the SDM's own footnote says
hardware enumerates it as 0 outside 64-bit mode; leaving it set would have been 4B.1's SEP defect a
second time. 4B.6's segment write does what `MOV Sreg` and `POP Sreg` already do — selector written,
cached base untouched — because a third spelling of the same load must not invent a fourth behaviour.

**`isa_surface.expected` moved by exactly 15 lines**, nine `CODE64` and six `CODE32`, all
`NoArm -> Executes`; `Executes` 4671 → 4686 and `NoArm` 1283 → 1268, nothing else. The nine joined
`final_forms.rs`'s segment-load exemption on a reason that is **measured rather than argued** — the
sampler had already executed a drawn `LFS` on the host and kept the change — so the exempt ceilings
moved 126 → 135 and 125 → 131 while the covered floors did not, and the `CODE64` gap list is empty
again.

**Two ratchets went red on their own and both were right.**
`census::the_population_nothing_checks` named six exempt rows no hand-written test executed, which is
exactly what it exists for: the width roster covered `LFS` at three widths and `LGS`/`LSS` at one each,
and it is now all nine encodings. `cpuid_with_no_hook_writes_exactly_the_default_words` caught the
`CPUID` change; **the assertion was inverted rather than deleted** — it encoded "remu64's CPUID is
mode-independent", which was true of the engine it described and is now false for one bit, and the
claim that the rest of the word is identical in all three modes survives at full strength.

**The bench was re-taken, ten invocations and one refused, and it measured that nothing moved.** All
four ratios were inside their bands *before* re-centring; centres moved −1.4%, +2.2%, −0.5%, −0.4%,
worst deviation 1.76–3.79%, **no band widened**. The rule would ask 8% for `cold_vs_hot` and the answer
is the same no the entry above it gives: a band that held nine of nine is not the band that needs
widening. This afternoon also vindicated the other half of that refusal — `straight_vs_hot` was 6.08%
with one run outside last time and 1.88% with nine of nine inside now, so **the 6.08% was the afternoon,
not the ratio**.

**The cost, which is the first data point toward a constant for semantic waves.** 4B.4 1,096 s; 4B.5
and 4B.6 1,255 s combined and genuinely interleaved rather than separable; 4B.7 811 s; and then
**1,959 s — 38% of the 5,121 s total — to get the tree green afterwards**, half of it the bench. A
semantic wave's cost is not its edits. The one structural signal: the only item that touched the
oracle's census (4B.6) is the only one that needed an exemption widened, two ceilings raised and a
coverage ratchet answered.

`gate: all 5 steps passed in 78.7s (tree 7a9d111908dc66c4, 304 .rs + 16 data files, unchanged across the run)`

**Verified at merge by two checks aimed at the shapes this project has been bitten by.** The first is
the idiom task 112 named one day earlier: `ip_width()` is an exhaustive match over `EngineMode` with
**no wildcard**, so every arm is observable and a fourth mode would be a compile error rather than a
silently shadowed arm — the new helper did not reintroduce the defect its own sibling was just found to
carry. The second is the "one site turned out to be several" shape that has now bitten three times —
`memory.rs` was seven, 4B.4's three were five, 4B.7's one writer was eleven. Grepping every direct
write to `RSP`/`ESP`/`SP` across `remu64/src` returns **nothing** outside `write_stack_reg` itself, over
17 call sites in two files, so the single-writer claim holds.

`isa_surface.expected` moved exactly as claimed and no further: **15 lines, every one `NoArm` →
`Executes`**, the nine `L{ss,fs,gs}_r{16,32,64}` at CODE64 and the six `r{16,32}` forms at CODE32.
Counted in the merged tree: `Executes` **4672 → 4687**, `NoArm` **1283 → 1268**. Its md5 moves to
`4f7528e4bfb01052930705887aea520e`, and that is the constant future briefs must quote.


## Task 114 — the CODE32 residue: 74 measured, 58 left, and two of the three "cannot" arguments were untested — 2026-09-13

Branch `task-114-code32-residue` from `8f8f232`, worktree `D:\claude-tmp\task-114-code32-residue`.

**The 74 was right, and it was right for the wrong reasons.** Re-measured before anything was read
out of a document, and it came back 74 with the recorded class breakdown exactly — 59 no-twin, 6
twin-scaffolding-only, 6 not-the-same-encoding, 3 not-straight-line. Task 113's six new `CODE32`
`LFS`/`LGS`/`LSS` rows went into the *exemption* list rather than the residue, which is why the
number did not move under it.

**16 rows closed with cases that run in 32-bit mode**, and the whole of the finding is that two of
the three "this cannot be written" arguments in `mode32_forms.rs`'s header had never been measured:

* **The six `moffs` rows** — the entire `not-the-same-encoding` class, now empty. Nothing had ever
  said they could not be written; they were simply behind the class label. `Harness::mode32_data_base`
  already existed for `decode.rs`'s absolute-`disp32` cases and is the whole mechanism.
* **The ten `PUSH Sreg` rows.** The header said the excursion "runs under selectors it installs
  itself", so seeding remu64 with this thread's would hand the two engines different inputs. Measured
  by pushing each of the six segment registers inside the excursion and reading the bytes back: the
  far jump loads **CS and nothing else**, so five of the six are exactly what `oracle::host_selectors`
  reads and the sixth is `COMPAT32_CS`.

**The measurement that made the other six of those ten writable is the one worth keeping.** A 32-bit
`PUSH Sreg` has an architecturally undetermined upper half — the SDM permits either a zero-extend or
a 16-bit move — and **the two engines take different branches of that permission**: over a scratch
page of `0xAA`, this host's `push cs` leaves `23 00 AA AA` and remu64's leaves `23 00 00 00`. Neither
is wrong. `Case::zeroing` blanks the slot after the draw, so the undetermined bytes are made
determined rather than excluded from the comparison, and what is left under test is the whole of what
the architecture specifies. Injection M2 — drop the `zeroing` — is six red rows on those two bytes.

**The 47-row 16-bit near-branch block is confirmed unreachable by the oracle, with a third obstacle
nobody had written down.** `oracle.rs`'s "faults inside the 32-bit excursion" exemption names two:
a handler that repairs CS as well as RIP, and `DISPATCH_HEADROOM`. There is a third, and it is first
in the path: `veh.rs`'s handler decides whether a fault is its own by testing the faulting *address*
against the armed code page, and a truncated 16-bit branch target is below `0x10000` — outside every
window, so the handler declines it and the process dies. A compat-mode fault could be recognised by
its `CONTEXT.SegCs` instead, which is a discriminator nothing else in this process can produce.

**What the block got instead is `remu64/tests/mode32_near_branch_test.rs`**, four hand-written tests
over thirteen encodings, and it is not a substitute for a hardware comparison and says so at the top.
remu64 gets the rule right — measured, not assumed, and the negative result matters because this is
the mode where task 113 found ten of eleven stack-pointer writers wrong. Three engine injections,
one failing test each and a different one each.

**No row was exempted.** `CODE32_EXEMPT_CEILING` is untouched at 131. `SGDT`/`SIDT m16&32` remain in
the gap list with the argument for exempting them written down and deliberately not taken — it is the
same measured argument their `CODE64` siblings already carry, and taking it would also owe the
`the_population_nothing_checks` ratchet a hand-written pin.

**Three floors came down and nothing was lost.** `CODE32_TWIN_FLOOR` 1566 → 1564,
`CODE32_TWIN_FLOOR_ANY_HOST` 1086 → 1084, `CODE32_PROBED_FLOOR` 1575 → 1567. Every departing row is
named in the constant's doc comment and arrived in `CODE32_COVERED_FLOOR`, which is the rule
`CODE32_TWIN_FLOOR` already wrote for itself after task 76. Covered 496 → 514, solo 282 → 300, Mode32
tests 43 → 45, Mode32 cases 546 → 564. Nothing under `remu64/src` changed, so `perf.recorded` did
not move and neither did `isa_surface.expected`.

**Verified at merge by re-running the census on the merged tree and checking the arithmetic of the
floors that fell**, since lowering one is the single thing the brief forbade except under a written
rule. Measured here: covered **496 → 514**, residue **74 → 58**, twin **1566 → 1564**, probed
**1575 → 1567**, solo **282 → 300**, Mode32 **43/546 → 45/564**. `514 − 496 = 18 = 16` new cases `+ 2`
promoted out of twin coverage; twin fell by exactly those two; probed fell by eight, being the same two
plus the six `moffs` rows the probe had been running and rejecting. **Every departing row arrives in
the covered set and the sums close**, which is what the `CODE32_TWIN_FLOOR` rule asks for. The class
`not-the-same-encoding` is gone entirely.

**And the raised floor was probed to see whether it is a ratchet or a number.** Dropping one entry —
`Pushd_GS` — from the new roster turns **two** checks red at once, and the second names the failure
mode that matters: *"Mode32 case coverage fell to 563 distinct cases, below the floor of 564, while 45
tests still reach the path — **so a roster was hollowed out rather than unhooked**."* A check that only
counted tests would have stayed green while the roster was gutted. Restored from a `cp -p` copy,
md5-identical.

**One controller suspicion raised and answered by the code rather than by the comment.** `zeroing` is
applied as `(PUSH_SLOT, 4)` — the whole four-byte slot, not the two undetermined bytes — which reads
like it stops comparing the selector itself. It does not: `Case::zeroed` fills the drawn **stack
input** after the draw and before either engine runs, so both start from zeros and the comparison is
untouched. The host's 16-bit move leaves an upper half that is already zero; remu64's zero-extend
writes zero; the selector bytes are compared in full. An assertion refuses a window outside the
compared stack, and it is applied in both modes deliberately, on the argument that a builder silently
doing nothing in one mode is the defect `Case::cl_max` refuses loudly.
