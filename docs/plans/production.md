# The road to production

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:executing-plans` (inline) or
> `superpowers:subagent-driven-development`. Steps use `- [ ]` for tracking.

**Goal:** both crates fully working and honestly documented, for both architectures, from both
input formats.

**This file is the ordering and the completion criteria, not a third copy of the work.** The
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

`rustup target add i686-pc-windows-msvc` is **installed for the pinned 1.98.0 toolchain**, and
the arrangement was verified end to end before this plan relied on it: `cargo +1.98.0 build
--target i686-pc-windows-msvc` produces a linked, running executable whose PE machine field is
`0x14c`, containing a real `extern "stdcall"` callee. So:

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
- [~] **P1.3 x87 — the roadmap's whole 1B list was already implemented**, which a probe by
  execution established and no reading would have. What was actually missing was different and
  worse: `WAIT`/`FWAIT` had no dispatch arm, so every `FN`-form instruction halted on its own
  first byte; and `FXRSTOR` silently dropped the entire x87 state. Both closed, along with the
  eight transcendentals' gating and eight real disagreements with silicon. **33 x87 encodings
  remain**, each named in `differential/x87.rs`: `FLDENV`, `FNSAVE`/`FRSTOR`, `FTST`/`FXAM`/
  `FXTRACT`, the `FI*` integer-arithmetic family, `FISTTP`, `FBLD`/`FBSTP`, and the 287
  no-ops. None blocks Stage 6.5, which needed the return path and now has it.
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
  else. Checked by adding a `Vfmadd231ps` arm — P1.7's next mnemonic — and confirming its masked
  EVEX form is still refused.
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

- [ ] **P1.7 FMA — the whole family, 96 encodings, nothing dispatches.** `VFMADD`/`VFMSUB`/
  `VFNMADD`/`VFNMSUB`/`VFMADDSUB`/`VFMSUBADD` × `132`/`213`/`231` × `ps`/`pd`/`ss`/`sd`.
  `-march=haswell` or `-ffp-contract=fast` turns every `a*b+c` in a float loop into
  `VFMADD231PS`, so any AVX2-era numeric binary halts on its first one. **This is the single
  largest thing between here and Phase 1's goal.** Rust's `f32::mul_add`/`f64::mul_add` are the
  fused primitive; the trap is that a non-fused `a*b+c` differs in the last bit and the oracle
  will say so.

- [ ] **P1.8 The singletons a list could never have found.** Each is present in one encoding and
  missing in its sibling, which is why they survived nine waves:
  `PSLLDQ` missing while `PSRLDQ` dispatches two lines away; the eight saturating
  `PADDS*`/`PADDUS*`/`PSUBS*`/`PSUBUS*` missing in their **legacy** XMM form while every `VPADDS*`
  dispatches; `VANDNPS`/`VANDNPD` missing while `VANDPS`/`VORPS`/`VXORPS` and legacy `ANDNPS` all
  dispatch; `VMOVD`/`VMOVQ` — the scalar↔vector boundary; `PCMPESTRI`/`PCMPESTRM` dispatching
  while their REX.W forms do not; `XSAVE`/`XRSTOR`/`XSETBV` missing while `XSAVEC64`/`XRSTOR64`/
  `XGETBV` dispatch. Then `MOVBE`, `ADCX`/`ADOX`, `VPEXTR*`/`VPINSR*`, `VPERMILPS`/`VPERMILPD`,
  F16C, and AES/PCLMUL (whose CPUID bits are correctly clear, so it is honest rather than
  broken).
  *(worth building alongside: the inverse test P1.5 recommends — **every mnemonic with a
  dispatch arm must dispatch in all of its `Code` forms**. That catches exactly the half-present
  shape above, which no reader and no mnemonic-level list can see, and it only fails when
  something is genuinely half-done.)*

## Phase 2 — PE images (new capability, x64 only, no 32-bit work needed)

`docs/plans/dual-architecture.md` **Stage 5**, six tasks, unchanged: grow the trampoline
region; PE parsing and section mapping with `object` (verified: one crate, `memchr`, already in
the lock, MSRV 1.85); base relocations; `PeProcess` as a second `ProcessTrait`; import binding
to the INT3 trampolines; and the `LoadLibraryExW` oracle.

Deliverable at the end of Phase 2: **`rdex` runs a function out of a 64-bit PE file**, with the
loader checked against the OS loader.

## Phase 3 — the 32-bit process layer

`docs/plans/dual-architecture.md` **Stage 6**, seven tasks. 6.1 first (architecture becomes a
fact the crate reads — it has *zero* callers today), then 6.2/6.3 together (nothing runs until
the address space and the TEB layout are both right), then the ABI.

6.7 is where the i686 fixture lands, and it is what makes the 32-bit ABI claim as strong as the
64-bit one. **Until it does, the tree must say the 32-bit ABI is hand-verified while the Win64
ABI is hardware-verified. They are not the same claim.**

## Phase 4 — performance, and the workload that needs it

- [ ] **P4.1 The decode cache** (`docs/ROADMAP.md` 3B). Its gate **must** include a
  self-modifying-code case: an obfuscator rewrites its own bytecode, so invalidation is what
  makes that workload correct rather than merely fast. Recorded here so the cache's author
  inherits the requirement rather than discovering it.
- [ ] **P4.2 `convert_register` → lookup table**, and the criterion benches that let either
  change be judged.
- [ ] **P4.3 Stage 7** (`docs/plans/dual-architecture.md`): the CPUID/RDTSC hooks, the synthetic
  PEB, the machine-readable state-delta record, and `RemoteMemory` over the existing protocol —
  which is the bridge to an external analysis tool, pointing the way the tool needs rather than
  the way it already points.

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
- [ ] **P5.2 `#![warn(missing_docs)]` and crate-level `//!` overviews on all four crates.** A
  library nobody can read the API of is not a library.
- [ ] **P5.3 `rustfmt.toml` / `clippy.toml`**, once CI enforces them.
- [ ] **P5.4 The TUI's open items** (`docs/ROADMAP.md` Tier 4): breakpoints, editable state, a
  memory panel, and the `Duration::ZERO` busy-poll that currently spins a core.
- [ ] **P5.5 Mode16 — decide in writing.** It has **zero tests**, no segment-base model, and no
  reachable hardware oracle (measured: no RPL=3 selector on this host names a 16-bit code
  segment). Either build the segmentation model (3-5 days — it is really "make Mode16 work"), or
  **document `EngineMode::Mode16` as flat-model-only and stop implying otherwise** (an hour).
  Recommendation: document. Nothing in the workspace uses it, and a half-supported mode that
  looks supported is the failure this project keeps removing.

---

## The claim the tree is allowed to make, at each phase

| after | 64-bit ISA | 32-bit ISA | Win64 ABI | Win32 ABI | dumps | PE |
| --- | --- | --- | --- | --- | --- | --- |
| today (P1.1 done) | hardware, float surface complete | hardware | hardware | — | yes | no |
| Phase 1 | hardware, **complete** | hardware | hardware | — | yes | no |
| Phase 2 | complete | hardware | hardware | — | yes | **x64, hardware-checked** |
| Phase 3 | complete | hardware | hardware | **hardware** (6.7) | yes | both widths |

The gate is local and stays local, by decision — see P5.1.
