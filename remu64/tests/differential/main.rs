//! Differential-fuzzing correctness oracle for remu64.
//!
//! # Why this exists
//!
//! remu64's regression tests are hand-written from the Intel SDM by the same
//! person who wrote the implementation. That is a single source of truth
//! checking itself, and it has already failed at least once in exactly the way
//! you would predict: a wrong ADC carry-out survived a full suite of passing
//! tests because the test author and the implementation author shared a
//! misreading (see `adc_carry_out_test.rs`).
//!
//! This harness removes the shared blind spot structurally rather than one
//! instruction at a time. It generates machine states, runs the *same* encoded
//! instruction on remu64 and on an independent reference, and compares
//! registers, flags and memory. No one has to have thought of the failing case
//! in advance.
//!
//! # The reference
//!
//! The host CPU — see `oracle.rs` for the mechanism and its limits. The
//! obvious alternative was Unicorn Engine, which remu64's own docs name as its
//! API model. It builds in this environment, but it is another software
//! emulator with its own flag-accuracy bugs, so as an authority on "what does
//! x86 actually do" it is strictly weaker than the silicon, and it would put
//! CMake and a C toolchain on the critical path of `cargo test`. The hardware
//! oracle needs neither.
//!
//! # Determinism and cost
//!
//! Seeded SplitMix64, no wall-clock input, so a failure reproduces exactly.
//! Each instruction draws from its own name-derived stream, so adding a case
//! never perturbs the values another case sees. Defaults are sized to stay
//! inside a normal `cargo test`; to fuzz harder:
//!
//! ```text
//! REMU64_DIFF_ITERS=200000 REMU64_DIFF_SEED=12345 cargo test -p remu64 --test differential
//! ```
//!
//! # Coverage
//!
//! Covered: the 64-bit-mode integer core — ADC/SBB/ADD/SUB/CMP/NEG/INC/DEC,
//! AND/OR/XOR/TEST/NOT, the shift and rotate family including RCL/RCR and
//! SHLD/SHRD, bit tests and scans, MUL/IMUL, and the flag-preserving moves —
//! at 8/16/32/64-bit operand sizes. See `cases.rs`.
//!
//! And with them, that family's **operand forms** rather than its arithmetic:
//! the direction bit (`02 /r` against `00 /r`), the `imm8` that is
//! sign-extended to the operand size, the 16-bit destinations that preserve
//! bits 63:16 beside the 32-bit ones that clear bits 63:32, the accumulator
//! short forms that carry their register in the opcode and have no ModRM byte
//! at all, and `TEST`'s undocumented `/1` alias. 122 encodings, every one of
//! which shares a handler with a case `cases.rs` already ran and none of which
//! had ever been compared against silicon, because what separates them lives in
//! `read_operand`/`write_operand` and not in the adder. See `alu_forms.rs`,
//! which asserts the `Code` every one of its cases assembles to — the roster's
//! whole subject is which encoding ran, and iced's assembler quietly prefers a
//! shorter form (`a.adc(rax, 1i32)` is `Adc_RAX_imm32`, not `Adc_rm64_imm8`,
//! which is how `cases.rs` came to have a case named `"adc r64,imm8sx"` that
//! has never seen a sign-extended `imm8`).
//!
//! Also covered: which way a conditional jump actually goes, for every one of
//! the 16 condition codes against each of those flag writers. Those cases run a
//! short sequence rather than a single instruction; see `branches.rs` for the
//! shape and for what it deliberately leaves out.
//!
//! And the rest of near control flow — CALL, RET, `RET imm16`, and the indirect
//! jumps and calls through a register, through memory, and through a
//! scaled-index jump table, plus the `push; ret` and `call next; pop` idioms.
//! Those compare an *absolute* address, which is a different number in each
//! engine by construction; `transfers.rs` explains how it is made comparable and
//! what each case pins.
//!
//! And: the SSE2 packed *integer* instructions with an XMM destination —
//! add/subtract, the bitwise family, the equality and signed-greater-than
//! compares, the multiplies, min/max/average, the saturating packs, the
//! unpack/shuffle permutations, the shifts by immediate and by register, the
//! widening moves, and PSADBW. See `packed.rs` for the roster and for the four
//! categories deliberately left out of it. Every generated state now carries
//! all 16 XMM registers, so the integer and branch cases above compare them
//! too: an instruction that has no business touching vector state and does is a
//! divergence there as much as here.
//!
//! And: the string operations — MOVS, STOS, LODS, SCAS and CMPS at all four
//! element widths, bare and under REP/REPE/REPNE, at address size 64 and (under
//! a `0x67` prefix) 32. Those cases generate a count, a direction and the buffer
//! the instruction walks, and compare what it wrote to that buffer as well as
//! the registers, because a miscounted copy leaves entirely plausible registers
//! behind. See `strings.rs`.
//!
//! And: packed and scalar floating point — the SSE arithmetic, logic, compare
//! and lane-movement families, the scalar single and double forms, COMISS and
//! UCOMISS, the conversions in both directions and between the two float
//! widths, and the VEX forms at 128 *and* 256 bits. MXCSR is transferred, and
//! pinned for everything but the square roots; NaN payloads are compared bit
//! for bit, because the SDM specifies them. The only result anywhere in this
//! harness that is *not* compared bit for bit is
//! `RCPPS`/`RCPSS`/`RSQRTPS`/`RSQRTSS`, whose value the architecture bounds
//! instead of naming — [`Approx`] argues that out rather than assuming it. See
//! `floats.rs` and `avx.rs`.
//!
//! And: x87 — the loads, stores, constants, stack movement, status and control
//! words and FNSTENV, including the `fldz; fnstenv; pop` GetEIP idiom; the
//! algebraic unary operations; all eight `FCMOVcc`, each against the `Jcc` that
//! reads the same flag; `FPREM`/`FPREM1` driven to completion through the SDM's
//! own C2 loop; and the transcendentals, whose specified rows are pinned exactly
//! and whose finite values are held to [`TRANSCENDENTAL_BOUND`] — or, for the
//! trigonometric four, to nothing, because x87's 66-bit-pi argument reduction
//! makes the host no reference for those. No FPU state is transferred; those
//! cases build the stack they need from the scratch page and both engines start
//! from the FNINIT state. See `x87.rs`.
//!
//! Every generated state also carries DF now, and every case compares it,
//! whatever else that case defines: DF goes in as an input and no instruction in
//! the roster writes it, so one that changed it has changed it wrongly.
//!
//! And: **32-bit mode**, which this file used to list as unreachable and no
//! longer can. The oracle runs in a 64-bit process, so instructions valid only
//! outside long mode — AAA, AAS, DAA, DAS, AAM, AAD, the legacy PUSHA/POPA/BOUND
//! forms — cannot be encoded into a 64-bit stub at all, and the AAA/AAS
//! 16-bit-vs-8-bit adjustment bug fixed in `29c78cd` lived precisely there.
//!
//! The note here used to say closing that gap meant an out-of-process i686
//! helper or wiring Unicorn in as a second backend. **Both were wrong**, and
//! measuring is what showed it: a 64-bit user-mode thread on Windows can
//! far-jump into selector `0x23` — a `DPL=3, L=0, D/B=1` code segment the OS
//! already keeps for 32-bit user code — run 32-bit instructions there, and
//! return through a `retf`. So the host CPU is the reference for
//! `EngineMode::Mode32` too, in this process, with no second binary, no
//! cross-compilation and no second software emulator whose flag bugs would be
//! the authority. [`mode32`] carries the host check, `oracle::Mode32Oracle` the
//! stub it gates, and `bcd.rs` the first roster to run through it: the six BCD
//! adjusts, register-only and thus the thinnest thing that could go first. Two
//! comparison rules are particular to this mode and set out where they are
//! implemented — everything is compared 32 bits wide (`Case::gpr_mask`),
//! and R8-R15 and XMM8-XMM15 are not compared against hardware at all, because
//! they do not exist in it (`compare`, which says plainly how much weaker the
//! check that replaces them is).
//!
//! And: **the decode divergences** — the bytes that are one instruction in
//! 32-bit mode and a different one in 64-bit. `40-4F` as INC/DEC rather than the
//! sixteen REX prefixes, `63` as ARPL rather than MOVSXD, `mod=00 rm=101` as an
//! absolute `disp32` rather than RIP-relative, and `D6` as SALC rather than #UD.
//! These are the cases a 64-bit oracle is not merely missing but structurally
//! incapable of expressing, and they carry a guard the BCD roster did not need:
//! `40` assembled at the wrong bitness is `FF C0`, which decodes as the same
//! mnemonic over the same register, so nothing but an assertion on the opcode
//! byte separates the case from a silently different program both engines would
//! agree about. See `decode.rs`.
//!
//! And with them: the string operations at the address size **32-bit mode makes
//! the default**, which `strings.rs` used to record as out of reach. The `0x67`
//! cases reach the same masking, but a bare `A5` is address size 64 in this
//! process and address size 32 in the excursion, and there is no prefix that
//! makes a 64-bit stub run the instruction those cases run — `67 A5` in 32-bit
//! mode is address size *16*.
//!
//! And with them, the rest of what the mode itself decides: **the four-byte
//! stack slot** and **PUSHA/POPA** in `stack32.rs`, and **the counter-register
//! branches** in `counters32.rs`. This list used to name the first two as
//! reachable and simply not done, and they are now done: `Push_r32`,
//! `Pop_r32`, `Pushfd`, `Popfd`, `Leaved`, `Enterd_imm16_imm8`, the `PUSH imm`
//! forms and all four of `Pushad`/`Popad`/`Pushaw`/`Popaw` run against the
//! silicon, with the *stack pointer* compared and not only the datum, which is
//! what a handler that moved it by eight and wrote four bytes would fail.
//! Two things measured along the way are recorded where they belong rather
//! than here: `Leavew`/`Enterw` were dropped because they decode identically
//! in 64-bit mode and the only difference left is a stack-pointer wrap this
//! oracle cannot reach (`stack32.rs`), and ECX cannot be told from RCX in this
//! mode at all, because the input is narrowed and the comparison masked to 32
//! bits — so what `counters32.rs` separates is ECX from **CX**
//! (`counters32.rs`).
//!
//! **How much of this suite that is, is measured rather than written down.**
//! The figure was first recorded as "8 of 269" by counting `Case::mode32`
//! constructor call sites, one of which was in a comment; the real number was
//! nine, and the difference is two rosters that reach one constructor from
//! several tests. `census.rs` re-runs this binary with one draw per case and
//! counts the tests that arrive at [`Harness::run_mode32_case`], which is the
//! single point every Mode32 case passes through, and fails if that count ever
//! falls. It prints the number on every run.
//!
//! **And so is which encodings this list actually covers.** The list below was
//! prose, and prose beside a generated artefact is this project's most-repeated
//! defect. `census.rs` now also records the `Code` variant of every instruction
//! every case executes — taken at [`Harness::run_all`], from the bytes the case
//! is about to hand both engines, so a roster nobody registered anywhere is
//! still counted — and partitions `tests/isa_surface.expected`'s `Executes` set
//! against it. Currently: of **2,409** `Code` variants that dispatch at
//! `CODE64`, **2,271** have an oracle case behind them, **131** carry a named
//! exemption, and **7** do not. At `CODE32` it is 290 covered, 129 exempt and
//! **1,842** not, which is what Phase 1 has left.
//!
//! **The `CODE64` gap list was empty and is not any more, and that is the
//! honest cost of P1.14 rather than a regression.** Setting `CPUID.(01H):ECX`
//! bit 26 and `CPUID.(0DH,1):EAX` bit 1 moved the whole XSAVE family into the
//! claimed set at once — `XSAVE`, `XSAVE64`, `XSAVEC`, `XSAVEC64`, `XRSTOR`,
//! `XRSTOR64` and `XGETBV` at `CODE64`, four of them at `CODE32` — and no case
//! covers them yet. The alternative was to leave a bit clear over four
//! instructions that dispatch, which is the dishonesty the bit exists to
//! prevent; a growing gap list is the measurement doing its job. See
//! `execute_xsave`'s doc comment in `engine/instructions/system.rs` for what a
//! case would have to erase and why that is costed work rather than an
//! impossibility.
//! Nothing this suite executes is missing from the `Executes` set, in either
//! bitness.
//!
//! Those five numbers have been wrong in this comment before — they sat at the
//! ALU batch's 1,374/101/927 through four waves that moved them — so read them
//! as the last hand-carried snapshot rather than as the measurement. The
//! measurement is `census.rs`'s, printed on every run, and it is what the
//! floors and ceilings are compared against.
//!
//! **The first published version of those numbers said 609 exempt and 541 not,
//! and it was wrong.** 500 of the 609 were an EVEX exemption whose stated
//! reason — no mask, no broadcast, no upper 256 bits, no ZMM state to transfer
//! — was true of the 668 encodings `engine/evex.rs`'s guard **refuses**, which
//! were never in the gap list at all, and false of every one of the 500 plain
//! EVEX.128/256 rows it actually removed. Those are the rows the guard lets
//! through *because* they are bit-for-bit the VEX computation, so a case for
//! one would be expected to pass. It is deleted; `avx.rs` carries the full
//! argument. A further 8 rows moved when DIV/IDIV came out of the faults
//! exemption, for the related reason that a post-draw divisor constraint makes
//! #DE impossible and the harness already has two constraints of that shape.
//! That constraint is [`DivPlan`] now, and the eight rows are covered: the
//! prediction the earlier revision of this paragraph made was tested by
//! removing it, and without it the test **process** dies with
//! `STATUS_INTEGER_OVERFLOW` rather than a case going red.
//!
//! **A further 37 rows moved the ceiling to 138 in the final gap wave**, and
//! **7 came back off it in the review of that wave, leaving 131.** Every one is
//! argued on `census.rs`'s `CODE64_EXEMPT_CEILING`: segment-register loads (7,
//! down from 14 — the read direction is covered now), far transfers (12),
//! `SGDT`/`SIDT` (2), `SLDT`/`SMSW` (6, a separate exemption because the fact
//! is the opposite one), `Bswap_r16` (1) and the two 80-bit x87 memory forms.
//!
//! **Those last two came back off it when the FPU stack became 80 bits wide.**
//! `FLD m80fp` and `FSTP m80fp` were exempt because an `f64` register could not
//! round-trip an 80-bit value; it is not an `f64` any more, the round trip is a
//! pair of byte copies, and the rows are covered by
//! `x87::eighty_bit_memory_operands`. That is the shape an exemption is supposed
//! to have — a fact about the engine, removed by changing the engine.
//!
//! Each bullet below that names a class of encoding no case can be written for
//! is therefore also an [`Exemption`](census::Exemption), living in the roster
//! that owns the fact and carrying its reason as a string the census prints.
//! Six exist: MMX (`packed.rs`), the instructions that fault inside the stub,
//! the ones that read host state remu64 does not model, and the two whose two
//! answers agree by coincidence (all three `oracle.rs`), and segment-register
//! loads, far transfers and `BSWAP r16`'s undefined result (all three
//! `final_forms.rs`). `x87.rs`'s slice is empty.
//! The rest of this list is prose because it describes how a *case* is built
//! rather than a property of a `Code`, and a predicate over `Code` cannot see
//! it.
//!
//! **Two things a planner must not read into the gap list**, which the
//! generated file now also states at its own head because the commit that first
//! shipped it got this wrong in prose. Both were written when the CODE64 half
//! was 927 rows long; that half is empty now, so read them against `CODE32`,
//! where every one of them still holds. About 41 of what were the CODE64 rows
//! are alias noise to be discounted before sizing anything — 24 fence rows
//! (LFENCE/MFENCE/SFENCE with seven ModRM aliases each), 12 `Sal_*` rows (the
//! `/6` alias of SHL), 5 `Prefetchreserved3..7`. And a set of rows are
//! **architecturally distinct rather than another operand form**, so batching
//! them with the operand-form work would be wrong: `Movsxd_r16_rm16` and
//! `Movsxd_r32_rm32` (which do not sign-extend at all), `Bswap_r16` (undefined
//! result per the SDM), `Cmpxchg16b_m128`/`Cmpxchg8b_m64`,
//! `Lea_r16_m`/`Lea_r32_m` (address truncated to the operand size),
//! `Enterq_imm16_imm8`, the 12 CODE64 RCL/RCR rows (all of them the `_1` and
//! `_imm8` count sources — the `D0`/`D1` `_1` forms *define* `OF` where the
//! `imm8` and `CL` forms leave it undefined for a count other than 1; **not**
//! the modulo-9/17 reduction, which `cases.rs` already covers through the `CL`
//! forms), the 16-bit stack forms, and the `Loop`/`Jecxz` counter-register
//! pairs. `VEX_Vmovsd_xmm_xmm_xmm_0F11` was on this list and is off it: its
//! `0F10` twin is covered and merges identically, so the merge is already
//! hardware-proven, and the `0F11` memory form is a *store* that zeroes
//! nothing — what the row adds is which ModRM field holds the destination,
//! which is the bulk category. The shift-and-rotate
//! group in particular is **not** "the forms where only the `_CL` form runs":
//! `Sal_rm8_CL`, `Sal_rm16_CL`, `Sal_rm32_CL` and `Sal_rm64_CL` are themselves
//! in the gap list.
//!
//! Not covered, and why:
//!
//! - **The rest of the mode-dependent surface**: `C4/C5` as LES/LDS rather
//!   than VEX. Not merely not done — remu64 does not implement
//!   LDS/LES/LFS/LGS/LSS or BOUND at all, and they decode cleanly at bitness 32
//!   and fall to the unsupported arm, so a case for one would report the same
//!   "refused to execute" on every draw. They are Stage 4B work, and the point
//!   of building this oracle first is that it will gate them when they land.
//!
//! - **`ENTER` with a nesting level above zero**, which is a gap in the engine
//!   rather than in this file and is **not** mode-dependent: `execute_enter`
//!   rejects a non-zero level in 64-bit mode too, so a case for one would
//!   report the same refusal on every draw at either bitness. It is listed
//!   separately because filing it under the mode-dependent surface, as an
//!   earlier revision of this list did, says something untrue about it.
//!
//!   `Mode16` stays out of reach by this route, and that was measured: a scan
//!   of every RPL=3 GDT selector found no user-reachable 16-bit code segment.
//! - **Faulting instructions**, meaning the ones whose whole behaviour is to
//!   leave the stub the hard way. This bullet used to say that all of them are
//!   out of reach because a fault inside the stub takes the test process down;
//!   that was true of the harness and it is not true any more. `veh.rs`
//!   installs a vectored exception handler that runs before the process dies,
//!   names the exception and resumes at a recovery pad, and `faults.rs` is the
//!   roster built on it. **UD2 and all three IRET widths are covered**: both
//!   engines refuse them, which is the comparison.
//!
//!   Three are still out of reach and for two different reasons, which is why
//!   `oracle.rs` now carries two exemptions where it carried one. INT3,
//!   `INT imm8` and SYSCALL are caught by the net perfectly well — the
//!   obstacle is that **remu64 delegates an interrupt to a hook and
//!   continues**, deliberately, so the comparison would be red on every draw
//!   for a design decision. INTO is the only row whose reason is still the
//!   harness: it is a CODE32 encoding and the net is armed around the 64-bit
//!   stub. Hand-written for those: `interrupt_test.rs` (INT3, `INT imm8`,
//!   SYSCALL) and `user_mode_fault_test.rs` (INTO in both OF states, port
//!   I/O). `ud2_test.rs` and `user_mode_fault_test.rs`'s `Iretd` case are now
//!   the *fallback* for rows the oracle covers rather than the only coverage
//!   they have.
//!
//!   The net is armed around **every** stub call, not only the declared
//!   faulting ones, so an unexpected fault anywhere in this suite is now a
//!   named failure — case, iteration, seed, exception code and byte offset —
//!   instead of a dead process carrying every other test's result with it.
//!
//!   **DIV and IDIV are not in that class**, though they were listed in it
//!   until the P1.12 review. #DE is avoidable rather than inherent: the harness
//!   already constrains generated inputs *after* the draw in two places
//!   (`Case::cl_max` rewrites the low byte of RCX, `Case::implicit_pointer`
//!   rewrites a whole GPR), and a constraint of the same shape — move a zero
//!   divisor to 1, and for `IDIV` a -1 divisor to -2, then bound the dividend's
//!   high half — makes #DE architecturally impossible. So a case
//!   can be written, has not been, and the 8 CODE64 and 6 CODE32 rows sit in
//!   the gap list. `mul_div_test.rs` covers `Div_rm64` and `Idiv_rm64` by hand
//!   today — two of the eight, which is why the rows are named here and the
//!   family is not — and
//!   `user_mode_fault_test.rs` — which an earlier revision of this list named —
//!   does not cover them at all.
//! - **MMX** was on this list until task MMX, when remu64 had no MM
//!   registers. It computes now, and `mmx.rs` compares it with the hardware.
//! - **AVX-512 and ZMM.** This bullet used to say "no EVEX support to compare
//!   against" and to carry an exemption. Both halves have to be split apart,
//!   because the tree contains two disjoint sets of EVEX rows and the exemption
//!   described one while removing the other.
//!
//!   The hazard the P1.5 probe found is real and is **closed**: an EVEX
//!   encoding decodes (remu64 hands iced no `DecoderOptions` that would refuse
//!   one) and dispatches on `Mnemonic`, so `vaddps zmm0{k1}, zmm1, zmm2`
//!   reached a 128/256-bit handler that knows nothing of the mask register, the
//!   broadcast or the upper 256 bits — 561 of 1733 EVEX encodings landed on a
//!   handler that way. P1.6's guard in `engine/evex.rs` now refuses every one
//!   of them, and `isa_surface.expected` records 668 CODE64 EVEX rows as
//!   `RefusedByGuard`. **Those rows were never in the gap list**, because the
//!   census partitions the `Executes` set only.
//!
//!   What *is* in the gap list is the other set: the **500** plain, unmasked,
//!   unbroadcast EVEX.128/256 rows the guard deliberately lets through, on
//!   `engine/evex.rs`'s argument that they are bit-for-bit the VEX computation
//!   over the state remu64 has. A differential case for one of those would be
//!   expected to *pass*, and needs only an `avx512vl` host-capability gate of
//!   the shape `REMU64_REQUIRE_AVX512F` and `tests/vpxorq_test.rs` already use.
//!   They are work, not an exclusion. See `avx.rs`.
//! - **The AVX/AVX2 encodings with no dispatch arm**, which `avx.rs` names in
//!   full. AVX2 is complete (172 of 172); AVX has 14 encodings missing. FMA
//!   used to head this list at all 96 encodings — P1.10 closed it, and
//!   `avx.rs` (updated in the same commit) is the authority for the current
//!   count.
//! - **A varied MXCSR rounding mode, for everything but the square roots and
//!   FMA**, and **the x87 80-bit memory formats**. Both are cases where
//!   remu64 holds less state than the hardware — its ordinary floating point
//!   is Rust arithmetic that inherits the *host process's* rounding mode
//!   rather than the emulated MXCSR, and its FPU stack is `f64` — so the
//!   divergence would be constant and uninformative rather than a finding.
//!   The square roots and FMA are the two families that derive their
//!   directed result from the nearest one instead of asking the host, so
//!   they *are* run under all four modes; `Case::rounding`, `floats.rs`,
//!   `x87.rs` and `fma::fma_directed_rounding` set out each in full.
//! - **Memory operands beyond the scratch stack**, and RIP-relative
//!   addressing, which cannot name the same byte in both engines.
//! - **`Mode16` string operations**, and the 16-bit address size generally.
//!   `Mode32`'s are covered above; 16 is out of reach for the same reason
//!   `Mode16` is, and additionally because SI/DI cannot name a data page the
//!   allocator puts above 64 KiB. The **64-bit element widths** are absent from
//!   the Mode32 roster for a narrower reason: they are `REX.W` plus the opcode,
//!   and `0x48` is `DEC EAX` in 32-bit mode — which is itself a case, in
//!   `decode.rs`.
//! - **Overlapping source and destination for MOVS.** Fast-string operation
//!   (SDM Vol. 1, §7.3.9.3) reorders the individual accesses, so an overlapping
//!   copy is one where the hardware is entitled to disagree with a correct
//!   element-at-a-time emulator. See `strings.rs`.
//! - **Instructions that read host state the emulator deliberately does not
//!   model** — RDTSC/RDTSCP, CPUID, RDRAND. These are not merely hard to
//!   compare, they are *wrong* to compare: since `cb5bfdd` remu64's TSC is a
//!   deterministic emulated counter precisely so that traces reproduce, while
//!   the host's is a free-running clock. The two are supposed to disagree, so
//!   an oracle case for them would report a divergence on every iteration and
//!   be silenced by whoever hit it next. Do not add one. If the TSC ever needs
//!   testing, it needs a state-machine test (does it advance monotonically by
//!   the documented step?), not a hardware comparison.
//!
//!   `SGDT` and `SIDT` are here too, and the final gap wave is what put them
//!   here rather than leaving them in the gap list. Both already **execute** in
//!   remu64, storing a base and limit for descriptor tables it does not have;
//!   on the host they store the kernel's real GDT and IDT bases, which are
//!   per-processor and move when the thread migrates. Measured: the host answers
//!   `0xfffff853_4b590000` and `0xfffff800_00100000` against remu64's zeroes.
//!   The distinction from `DIV`, which was moved *out* of an exemption for the
//!   opposite reason, is that a divide faults on a **subset** of its inputs and
//!   the harness can shape the input out of that subset; there is no subset of
//!   any input for which remu64's zeroed `gdtr` equals a live kernel address.
//! - **`SLDT` and `SMSW`, which are a different fact and now a separate
//!   exemption.** The wave that exempted them said the same thing about them as
//!   about `SGDT`/`SIDT` — that no input makes remu64's invented `CR0` equal
//!   this machine's — and its review measured that **false**: `CpuState::new`
//!   sets `ldtr: 0` and `cr0: 0x8005_0033`, and this host answers exactly those,
//!   so the two engines agree bit for bit on every draw. They are still exempt,
//!   and for the opposite reason: 0x80050033 is the standard Windows x64 `CR0`
//!   and Windows x64 uses no LDT, so the agreement is a coincidence of two
//!   constants rather than anything the architecture pins, and a case would pin
//!   remu64's constant to this host's — the "follow the SDM rather than the
//!   host" rule. Whether answering with an invented value is the right thing
//!   for remu64 to do at all is a live question and a P1.13-shaped one;
//!   exempting the rows says only that this oracle cannot be what decides it,
//!   and the measurement makes the question sharper, because the constant is
//!   currently right by luck. `oracle.rs` carries both exemptions.
//! - **Segment-register *loads*.** `MOV Sreg, r/m` and `POP FS`/`GS` at both
//!   widths — and only those. A load is invisible to this oracle: the stub
//!   transfers GPRs, XMM/YMM, RFLAGS and MXCSR and no segment register at all,
//!   and `X86State` has no field for one, so the only thing a case could
//!   compare is the stack pointer a `POP` moved. Making the load visible is a
//!   change to the state transfer and to `compare`, not a case. `DivPlan`'s
//!   answer to "a drawn value faults" — constrain it after the draw — does not
//!   rescue it either: the selectors this process may load are a handful of
//!   platform constants rather than a subset of a drawn range, and for `GS` any
//!   load at all zeroes the base that holds this thread's TEB.
//!
//!   **The read direction is covered and is no longer here.** `PUSH FS`/`GS`
//!   and `MOV r/m, Sreg` were exempt on the same sentence until the review
//!   measured it false for them: neither engine executes a selector load, the
//!   host's selectors are process constants, and seeding remu64 with what the
//!   host reports is `Harness::data_base`'s shape one fact along. All seven
//!   `CODE64` rows are cases now — `final_forms.rs`'s `the_segment_reads` —
//!   and the fourteen `CODE32` rows are in the gap list, because a case that is
//!   merely unwritten is not an exemption. `final_forms.rs` carries what is
//!   left of the exemption.
//! - **Far transfers.** `CALL m16:16/32/64`, `JMP m16:16/32/64` and every width
//!   of `RETF`. The same fact at the control-flow end of it: they load CS, the
//!   stub runs on a flat 64-bit code segment its own `retf` depends on, and
//!   remu64 has no descriptor table to load from. `final_forms.rs` carries the
//!   exemption.
//! - **`BSWAP r16`**, whose *result* the SDM leaves undefined and which
//!   `execute_bswap` refuses outright (`InvalidOperand` for any register size
//!   but 4 or 8, which is why the surface file still calls the row
//!   `Executes` — a handler ran, to its own error). There is nothing to
//!   compare on either side, and `Case::defined` covers flags rather than
//!   registers, so holding the destination out would be a change to `compare`.
//!   The 32- and 64-bit forms are covered in `cases.rs`.
//! - **The general-purpose and system encodings with no dispatch arm.** The
//!   P1.5 probe enumerated every `Code` variant `iced_x86` has, built each from
//!   its own `OpCodeInfo` operand kinds, executed it in the engine and looked
//!   for the dispatch table's one fall-through arm. Over the general-purpose
//!   integer, `CMOV`, string, `BMI1`/`BMI2`, `POPCNT`/`LZCNT`, cache, `XSAVE`
//!   and system families in 64-bit mode: **843 encodings probed, 742 dispatch,
//!   101 do not.**
//!
//!   **Where that number comes from, because a hand-carried count beside a
//!   generated artefact is this project's most-repeated defect.** It is the
//!   P1.5 probe's, adjusted for what has been closed since, and it is carried
//!   by hand because it *cannot* be re-taken from `tests/isa_surface.expected`:
//!   that file records only the **claimed** universe, so
//!   `RDRAND`/`RDSEED` and `CLWB` are absent from it entirely rather than
//!   listed as `NoArm`, and it carries no family tag to select the probe's
//!   subset by. The `XSAVE` family was named here for the same reason until
//!   P1.14 set `CPUID.(01H):ECX` bit 26; seven of its rows are now *in* the
//!   file, which is why the adjustment below is re-takeable and the others
//!   still are not. (`RESERVEDNOP` was named here too and is
//!   the exception that the whole-branch review caught: it *is* in the file,
//!   27 rows of it — `grep -cE '^CODE64 .*Reservednop'` — 24 `NoArm` and 3
//!   `DecoderRejects`. The paragraph's conclusion survives on the other four;
//!   one of its five supporting facts did not, in a paragraph written
//!   expressly to establish provenance.) Re-taking it means re-running the
//!   P1.5 probe, not grepping. MOVBE moved six more rows from missing to dispatched (736/107 to 742/101):
//!   `grep -cE '^CODE64 Movbe_.* Executes' remu64/tests/isa_surface.expected`.
//!   The preceding adjustment was **P1.14**, which
//!   moved `XSAVE`, `XSAVE64`, `XRSTOR` and `XSAVEC` out of the list below and
//!   took the figure from 732/111 to 736/107 — re-takeable in one line:
//!   `grep -cE '^CODE64 (Xsave_mem|Xsave64_mem|Xrstor_mem|Xsavec_mem) Executes' remu64/tests/isa_surface.expected`
//!   answers 4. Before it, **P1.9** moved `ADCX`/`ADOX`'s four encodings out
//!   and took it from 728/115 to 732/111, by
//!   `grep -cE '^CODE64 Ad(c|o)x_.* Executes'` on the same file. Whoever closes
//!   the next entry below should subtract the same way and say so here.
//!
//!   By name, and split by whether user-mode code can reach them:
//!
//!   * **User-mode, and a compiler or a packer emits these.** `RDRAND`/`RDSEED` (6); `CLWB` (1);
//!     `UD0`/`UD1` (6 — `UD2` dispatches, its two siblings do not);
//!     `XSAVEOPT`/`XSAVEOPT64`/`XSAVES`/`XSAVES64`/`XRSTORS`/`XRSTORS64`/
//!     `XSETBV` (7 — this was 11 until P1.14 gave `XSAVE`, `XSAVE64`, `XRSTOR`
//!     and `XSAVEC` arms alongside the `XSAVEC64`, `XRSTOR64` and `XGETBV`
//!     that already had them. Of the seven that remain, the two `XSAVEOPT`
//!     widths would be an `XSAVE` under another name here, since this engine
//!     reports `XINUSE` as all-ones; `XSAVES`/`XSAVES64`/`XRSTORS`/`XRSTORS64`
//!     are supervisor instructions over `IA32_XSS`, which this engine has no
//!     model for; and `XSETBV` is CPL-0. None has a CPUID bit set, and
//!     `cpuid_honesty_test.rs` holds `CPUID.(0DH,1):EAX` to that); and
//!     `RESERVEDNOP`
//!     (27 — the `0F 0D` and `0F 18`–`0F 1F` multi-byte-NOP encodings other
//!     than the canonical `0F 1F /0`, which does dispatch as `Mnemonic::Nop`.
//!     No compiler emits these; obfuscators do).
//!   * **Segment and descriptor-table access.** `LAR`, `LSL`, `VERR`, `VERW`,
//!     `STR`, `LLDT`, `LTR`, `LGDT`, `LIDT`, `LMSW`, `CLTS`, `SWAPGS`, and the
//!     far-pointer loads `LFS`/`LGS`/`LSS`. The **read** half of this family
//!     dispatches — `SGDT`, `SIDT`, `SMSW` all have arms — and only the write
//!     half and the segment-limit queries do not.
//!   * **Privileged and mode-transfer.** `HLT`, `INVD`, `INVLPG`, `WBINVD`,
//!     `RSM`, `INT1`, `RDMSR`/`WRMSR`, `RDPMC`, `MONITOR`/`MWAIT`,
//!     `SYSENTER`/`SYSEXIT`/`SYSEXITQ`, `SYSRET`/`SYSRETQ`. `cpuid_honesty_test.rs`
//!     asserts the last two groups stay missing while their CPUID bits stay
//!     clear, so implementing one without setting its bit fails there.
//!
//!   In **32-bit mode**, the same probe over the 183 encodings reachable only
//!   there finds 133 dispatching and 50 not; the in-scope ones are `BOUND`,
//!   `LDS`/`LES`, the 32-bit `LGDT`/`LIDT` and `LOADALL`. That confirms the
//!   mode-dependent bullet at the top of this list rather than adding to it.
//!
//! None of the above can leak into the covered cases by accident. A comparison
//! executes only the bytes its case names — one instruction for `cases.rs` and
//! `packed.rs`, and for `branches.rs` a fixed sequence built from that same
//! vocabulary plus MOV and JMP — so nothing nondeterministic runs "nearby" and
//! perturbs a result.
//!
//! # Cases that pass without testing anything
//!
//! Running the same bytes on both engines and finding they agree is only
//! evidence if the inputs could have separated a right implementation from a
//! wrong one. They often cannot: `or; ja` on independent operands never sets
//! ZF, and `pcmpeqw` on independent operands never finds an equal lane, so
//! either would agree with the hardware no matter what the emulator did with
//! the condition. `gen_state` builds relations between the operand pair to
//! reach those inputs, and `finish` then *checks* that they were reached —
//! branch cases must have gone both ways, packed cases must have varied their
//! result and produced unequal lanes, and an add or subtract must have carried
//! out of a lane. A case that cannot meet those by construction declares why,
//! and the declaration is verified in the opposite direction too.
//!
//! String cases are held to the same standard, over termination rather than
//! values: each must have been given an empty count and a long one, must have
//! run in both directions, and — if it is a REPE or REPNE — must have been seen
//! both stopping early and running its count out, since a conditional repeat
//! whose data never matches is indistinguishable from an unconditional one.
//!
//! And the BCD adjusts, over their *inputs*. Each of the six is a correction
//! that runs only when a condition on AL and AF holds and does nothing at all
//! when it does not, so a run whose draws all landed on one side of that
//! condition agrees with the hardware however wrong the other side is. Each
//! must be shown to have seen a low nibble of AL on both sides of 9 and AF both
//! set and clear, and DAA and DAS additionally AL on both sides of `0x99`,
//! which is the second and independent condition they test.
//!
//! And the decode divergences, each over the one input condition that separates
//! it: ARPL must be shown to have been fed a destination RPL both below and not
//! below the source's, since on the second it does nothing at all; SALC must
//! have arrived with CF both set and clear, since CF is the only thing it reads;
//! INC and DEC must have been made to cross the 32-bit boundary, which is the
//! draw where routing them through the ADD helper would show up as a CF the SDM
//! says they leave alone; and an absolute-`disp32` case must be shown that the
//! bytes at the address it names actually varied. See [`Mode32Reach`].
//!
//! And the `CMP*` families, over their *roster* rather than their draws. Eight
//! predicates live in the imm8, four of them defined entirely by what they
//! answer on a NaN and two — NLT, NLE — being the ones an implementation gets
//! wrong by negating LT and LE. No number of iterations of the EQ case reveals
//! that the other seven were never assembled, so `finish` requires every family
//! that appears in a run to have appeared with all eight. See
//! [`predicate_cases`].

// The oracle allocates its RWX stub page through VirtualAlloc and executes it
// in-process, so it is x86-64 Windows only. Elsewhere this target compiles to
// nothing rather than failing the build.
#![cfg(all(windows, target_arch = "x86_64"))]

mod aes;
mod alu_forms;
mod avx;
mod bcd;
mod bmi_forms;
mod branches;
mod cases;
mod census;
// The census record's writer, shared by path with `rdex`'s two censuses; see
// the module's own header for why it is a `#[path]` include and not a crate.
#[path = "../census_record/mod.rs"]
mod census_record;
/// Whether a re-run hand-written sibling passed, and why not: one copy
/// shared with `rdex`'s `api_census.rs` (follow-up review F3).
#[path = "../census_sibling/mod.rs"]
mod census_sibling;
mod clmul;
mod counters32;
mod decode;
mod encoding_fuzz;
mod evex_forms;
mod exclusions;
mod faults;
mod final_forms;
#[cfg(target_env = "msvc")]
mod fixed_whp;
mod floats;
mod fma;
mod legacy_shift_count;
mod legacy_sse_wide;
mod mmx;
mod mode32;
mod mode32_blind;
mod mode32_forms;
mod mode32_residue;
mod mode32_trunc;
mod mode_probe;
#[path = "../common/mxcsr_mask.rs"]
mod mxcsr_mask;
mod mxcsr_sticky;
mod oracle;
mod packed;
mod remu;
mod shift_cond32;
mod shift_cond_forms;
mod stack32;
mod state;
mod strings;
mod transfers;
mod upper_half;
mod veh;
mod vex_shift_count;
mod vex_vector_forms;
mod x87;
mod x87_image;
mod x87_mode32;
mod xsave;

use std::collections::{BTreeMap, HashSet};

use iced_x86::code_asm::{CodeAssembler, IcedError};
use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};

use oracle::{Mode32Oracle, NativeOracle, STACK_HI, STACK_LO, STACK_OFF, narrow_to_mode32};
use state::{
    ARITH_FLAGS, DEFAULT_LANES, DF, GPR_NAMES, LaneKind, MXCSR_DEFAULT, MXCSR_MODE, Rng, X86State,
    gen_state, lane_is_denormal, lane_is_inf, lane_is_nan, lane_mask, lane_of,
};
#[path = "../common/draw_config.rs"]
mod draw_config;
use draw_config::{env_num, seed_for};
use strings::{Repeat, StringPlan};

/// Draws per case.
///
/// It was 256 and pinned by nothing: the only use of `self.iters` is two loop
/// bounds, and until [`IntReach`] was added no assertion anywhere depended on
/// how deep the integer half of this harness drew. Measured rather than
/// guessed, and the measurement is what moved it:
///
/// * the tightest class the integer tally now asserts — `adc rex.r64,r64`
///   producing a **zero result**, which needs R9 to be the negation of R8 and
///   is reached only through `gen_value`'s edge values, since `gen_state`
///   relates RBX to RAX and no other pair — first lands at draw **195** under
///   the default seed. At 256 that leaves a quarter of the budget as headroom,
///   which sounded fine until the seed was varied;
/// * at `REMU64_DIFF_SEED` 1 and 12345, `sbb al,imm8` and `sbb eax,imm32`
///   reach 256 draws without ever setting **OF**. Both subtract `-1`, so a
///   signed overflow needs the destination to be exactly the largest positive
///   value of its width *and* CF clear — reachable, and about a one-percent
///   event per draw, which 256 draws miss about one run in ten;
/// * all six seeds tried satisfy every class at **320**, and the whole
///   differential suite is green there.
///
/// So 320, and the number now has something behind it that notices if the
/// draws stop reaching what the instructions' rules are stated in.
const DEFAULT_ITERS: usize = 320;
const DEFAULT_SEED: u64 = 0x5EED_0000_C0FF_EE01;

// Individual flag bits, for per-case "which of these does the SDM actually
// define" masks.
pub const CF: u64 = 0x001;
pub const PF: u64 = 0x004;
pub const AF: u64 = 0x010;
pub const ZF: u64 = 0x040;
pub const SF: u64 = 0x080;
pub const OF: u64 = 0x800;

/// Where a branch sequence records the path it took. R15 is never an operand of
/// any generated instruction, so whatever is in it at the end names the side of
/// the branch that ran.
pub const WITNESS_REG: usize = 15;
pub const BRANCH_TAKEN: u64 = 0x7A;
pub const BRANCH_NOT_TAKEN: u64 = 0x4E;

/// Every packed case writes XMM0, so that is the register its coverage checks
/// read. Packed instructions with a GPR destination — PMOVMSKB, PEXTRW — are
/// outside this batch; see `packed.rs`.
pub const DEST_XMM: usize = 0;

/// Where a memory-operand case finds its two generated operands, as offsets
/// from the entry RSP.
///
/// x87 has no way to be handed a value except through memory, so the XMM pair
/// `gen_state` builds is copied into the scratch page at these offsets and the
/// sequence addresses it there. Both are well below the window a PUSH or a CALL
/// reaches, and well above `STACK_LO`.
pub const X87_SRC_A: i32 = -0x700;
pub const X87_SRC_B: i32 = -0x6E0;
/// Where such a case is expected to write, so a divergence names a slot rather
/// than an offset.
pub const X87_DST: i32 = -0x6C0;
/// And the 28-byte window `FNSTENV` fills.
pub const X87_ENV: i32 = -0x680;

/// The eight predicates a `CMP*` imm8 encodes, with the names the SDM gives
/// them.
///
/// Four of the eight are about NaN and nothing else: UNORD and ORD ask only
/// whether an operand is one, and NLT/NLE are *not* the negations of LT/LE on
/// unordered inputs — they answer true where LT and LE answer false, which is
/// the point of having them at all. An implementation that built them by
/// negating is wrong exactly on the draws the float generator is built to
/// produce.
///
/// One table, here, rather than one per roster: `floats.rs` and `avx.rs` both
/// enumerate these, and [`Harness::finish`] reports a missing predicate by
/// name, so a second copy is a second thing to keep in step.
pub const PREDICATES: [(&str, u32); 8] = [
    ("eq", 0),
    ("lt", 1),
    ("le", 2),
    ("unord", 3),
    ("neq", 4),
    ("nlt", 5),
    ("nle", 6),
    ("ord", 7),
];

/// Build one case per predicate, each declaring the predicate it selects.
///
/// The declaration is the point. A compare roster is eight nearly identical
/// cases, and the failure mode is not that one of them is wrong but that one of
/// them is *absent* — a family tested on EQ alone passes while saying nothing
/// whatever about the seven predicates that are only reachable through the
/// imm8. Going through this constructor means a roster cannot both use the
/// harness and forget to say which predicates it covered, and `finish` then
/// checks the answer is all eight.
pub fn predicate_cases(
    family: &'static str,
    mut build: impl FnMut(&str, u32) -> Case,
) -> Vec<Case> {
    PREDICATES
        .iter()
        .map(|(name, imm)| build(name, *imm).predicate(family, *imm))
        .collect()
}

/// One case's declaration that it exercises `imm` of the `family` compare.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PredicateUse {
    /// The instruction the predicates belong to — `"cmppd"`, `"vcmpps ymm"`.
    /// Coverage is required per family, so two families in one harness are
    /// checked independently.
    pub family: &'static str,
    /// The `imm8[2:0]` value, an index into [`PREDICATES`].
    pub imm: u32,
}

/// What the architecture allows a packed case's result to look like.
///
/// The default demands that a case's result both varied across draws and, on
/// some draw, had lanes that differed from each other — otherwise the case
/// would pass against an implementation that computed one lane and broadcast
/// it. A few instructions cannot meet that by construction: `pxor xmm0, xmm0`
/// is always zero, `pshufd 0x00` always broadcasts. Those are worth testing
/// anyway, so they declare their shape — and the declaration is checked in both
/// directions, because a case that declared itself pinned and then varied means
/// the declared reason is wrong.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LaneShape {
    /// Nothing pins the result: it must be shown to vary, and to have unequal
    /// lanes.
    Free,
    /// Every lane of the result is architecturally identical to every other.
    Uniform,
    /// The result is architecturally the same value on every input.
    Pinned,
}

/// What a BCD case has to be shown to have been fed, over and above having run.
///
/// Four of the six — AAA, AAS, DAA, DAS — branch on
/// `(AL AND 0FH) > 9 OR AF = 1`, and on the side that is not taken they do
/// nothing at all. A case fed only inputs that take one side agrees with the
/// hardware whatever the emulator does with the other: exactly the empty
/// agreement `finish` already refuses for a conditional branch that only ever
/// went one way. DAA and DAS then test a *second*, independent condition —
/// `old_AL > 99H` — which is where the correction that makes them decimal
/// rather than merely nibble-wise lives, so they need draws on both sides of
/// that too.
///
/// AAM and AAD read neither the low nibble nor AF, and are held to the same
/// requirement anyway. It is the cheapest available statement that AL spanned
/// the decimal-digit boundary their division and multiplication are defined
/// around — and a roster in which one case is exempt from the coverage rule is
/// a roster where the exemption is the first thing to spread.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BcdReach {
    /// Both sides of `(AL AND 0FH) > 9`, and both settings of AF.
    LowNibble,
    /// Those, and both sides of `old_AL > 99H`.
    LowAndHighNibble,
}

/// What a decode-divergence case has to be shown to have been fed.
///
/// [`BcdReach`]'s argument, one roster along. The cases in `decode.rs` are
/// there because the same bytes name a different instruction in the two modes,
/// and `decode::verify32` is what pins that — statically, before a single draw
/// runs. What it cannot pin is whether the *inputs* could separate a right
/// implementation from a wrong one, and for three of the four families they
/// easily could not: ARPL does nothing at all unless the destination's RPL is
/// below the source's, SALC's whole content is the flag it reads, and an
/// absolute-`disp32` case addressing a window that never changed would agree
/// with a wrong address that also never changed. `counters32.rs` joined them
/// for the same reason and one roster later: LOOP and JECXZ read a register
/// whose two candidate widths agree on almost every value a draw produces.
///
/// Every variant reduces to the same two-sided question, and `finish` checks
/// both sides were reached — including, for [`Mode32Reach::Wrap`], the claim
/// that one side is unreachable by construction, which is verified in the
/// opposite direction the way [`Case::constant`] is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode32Reach {
    /// ARPL with a register destination: draws must have reached both
    /// `DEST[RPL] < SRC[RPL]`, where the adjustment runs and ZF is set, and
    /// `DEST[RPL] >= SRC[RPL]`, where nothing but ZF moves.
    ArplReg { dest: usize, src: usize },
    /// The same, for the form whose destination is an absolute `disp32`: the
    /// destination RPL comes out of the shared scratch window at `offset`.
    ArplMem { offset: usize, src: usize },
    /// INC/DEC `reg`: some draw must carry (`up`) or borrow out of 32 bits.
    ///
    /// That is the draw an INC routed through the ADD helper gets wrong — it
    /// writes a CF the SDM says INC leaves alone — so it is the one input that
    /// separates INC from `add reg, 1`. `pinned` declares a register whose
    /// input the harness fixes and which therefore *cannot* reach it; that
    /// claim is checked in both directions.
    Wrap { reg: usize, up: bool, pinned: bool },
    /// SALC: both settings of CF on entry. The instruction reads nothing else,
    /// so a run that only ever saw one of them tested nothing.
    Carry,
    /// An absolute-`disp32` operand naming `offset` in the shared scratch
    /// window: the dword there must have taken more than one value, or an
    /// implementation that computed the wrong address would have read the same
    /// bytes as the right one.
    Data { offset: usize },
    /// A counter-register case — `LOOP`, `LOOPE`, `LOOPNE`, `JECXZ`, `JCXZ` —
    /// whose sequence shapes the drawn `reg` down to the two bits that decide
    /// the answer, with [`COUNTER_SHAPE`]. All four of those shapes must have
    /// been drawn: it is bit 16 that separates ECX from CX and bit 0 that
    /// separates a counter that reaches zero from one that does not, and a run
    /// that saw only some of the four compared the two widths on exactly the
    /// values where they agree. `reads_zf` additionally requires both settings
    /// of the flag LOOPE and LOOPNE fold in — drawn as whether EAX and EBX
    /// arrived equal, since the sequence's `cmp` is what installs it.
    /// See `counters32.rs`.
    Counter { reg: usize, reads_zf: bool },
    /// A conditional branch whose flags come from `cmp left, right`: the `tttn`
    /// encoding `cc` must have been **true on some draw and false on another**.
    ///
    /// A branch case whose draws all went the same way compared one arm of the
    /// sequence and never reached the other, so an implementation that always
    /// took the branch — or never did — would have passed it. That is not
    /// hypothetical for the rarer conditions: `JO` needs a signed `CMP` that
    /// overflows, and `JP` a particular parity of the low byte.
    ///
    /// The condition is evaluated here from the drawn inputs rather than read
    /// out of the result, which is the only way round that works: the flags the
    /// branch reads are the ones the sequence's own `cmp` installs, and they are
    /// gone from the compared state by the time the case ends. It is a
    /// *coverage* predicate and never a comparison — nothing here decides
    /// whether a case passes, only whether its draws reached both arms — so
    /// re-deriving `CMP`'s flags at this one place cannot make a wrong answer
    /// look right. See `mode32_forms.rs`.
    Condition { cc: u8, left: usize, right: usize },
    /// A 16-bit effective address — `67`-prefixed `LEA` at bitness 32, whose
    /// base and index are the 16-bit `BX`/`BP`/`SI`/`DI` and whose result the
    /// architecture wraps at 64 KiB. Some draw must have carried
    /// `base + index + disp` **outside** `0..=0xFFFF`, and some draw must
    /// have kept it inside: an implementation that computed the address at
    /// 32 bits agrees with the 16-bit one on every draw that does not wrap,
    /// and one that always subtracted 64 KiB agrees on every draw that does.
    /// `regs` names the two registers by `X86State::gpr` index (`None` for a
    /// form without that slot) and `disp` is the sign-extended displacement.
    /// See `mode32_blind.rs`.
    Address16 { regs: [Option<usize>; 2], disp: i32 },
}

/// Whether the `tttn` condition `cc` holds after `cmp left, right` on two
/// 32-bit values. See [`Mode32Reach::Condition`].
fn cmp32_condition(cc: u8, left: u32, right: u32) -> bool {
    let result = left.wrapping_sub(right);
    let cf = left < right;
    let zf = result == 0;
    let sf = result >> 31 != 0;
    let of = ((left ^ right) & (left ^ result)) >> 31 != 0;
    let pf = (result as u8).count_ones().is_multiple_of(2);
    let taken = match cc >> 1 {
        0 => of,
        1 => cf,
        2 => zf,
        3 => cf || zf,
        4 => sf,
        5 => pf,
        6 => sf != of,
        _ => zf || (sf != of),
    };
    // The low bit of every `tttn` encoding is the negation.
    taken != (cc & 1 == 1)
}

/// The bits a counter case's sequence keeps of the drawn counter register.
///
/// Bit 0 and bit 16, and the reason for each: with bit 16 set and bit 0 clear
/// the register is nonzero while CX is zero, which is the *only* input on which
/// a 16-bit counter and a 32-bit one give different answers; bit 0 is what
/// decides whether the decremented counter lands on zero, and so which way
/// LOOP goes. A counter left as drawn reaches the first of those about twice in
/// a hundred draws and could pass a whole default-length run without it.
///
/// Defined here rather than in `counters32.rs` because [`Mode32Reach::Counter`]
/// has to apply the same mask to the input that the case's own `AND` applies to
/// the register; two copies of it could disagree and the tally would then be
/// counting shapes the instruction never saw.
pub const COUNTER_SHAPE: u32 = 0x0001_0001;

/// How much of a case's result is an *approximation* rather than a value the
/// architecture pins.
///
/// `RCPPS`, `RCPSS`, `RSQRTPS` and `RSQRTSS` are the four instructions in this
/// suite whose result is not a number the SDM names. It promises a bound and
/// nothing more — "|Relative Error| ≤ 1.5 ∗ 2^−12" — and leaves the value to the
/// implementation, which is why two CPUs that both obey the specification
/// disagree bit for bit and why a Newton step is what compilers wrap them in.
///
/// So a bit-for-bit comparison here would not be a correctness test at all: it
/// would pin remu64 to *this* CPU's lookup table, pass on this machine, and
/// fail on the next one for a reason that is not a bug. Dropping the four out
/// of the oracle instead would be worse — the operand routing, the lane order,
/// the special-value table and the scalar forms' untouched high lanes are all
/// exactly specified, and all of them are things an implementation gets wrong.
///
/// What is compared is therefore what the architecture actually guarantees:
///
/// - every result that is a NaN, an infinity or a zero must match **bit for
///   bit**. Those are the rows of the SDM's result table for these
///   instructions, and they are pinned exactly like any other result;
/// - every finite non-zero result must agree with remu64's to within the SDM's
///   relative-error bound. remu64 returns the correctly-rounded exact value —
///   see `sse_reciprocal` — so this reads as "the hardware's approximation is
///   as accurate as the specification requires", which is the whole of what the
///   specification says.
///
/// A wrong lane, a wrong operand, a missed special value, or a scalar form that
/// clobbered its destination's high lanes all still fail. Only the low bits of
/// an approximation are let through, and only where the architecture itself
/// declines to name them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Approx {
    /// Every lane of the result is an approximation — the packed forms.
    AllLanes,
    /// Only lane 0; the rest are the destination's own bits, copied, and must
    /// match exactly. The scalar forms, where copying too much is the
    /// characteristic bug.
    ///
    /// The scalar approximations are all VEX.LIG or SSE, so no case combines
    /// this with `.wide()`; if one ever did, the upper half would correctly be
    /// held to bit equality throughout, since it contains no lane 0.
    LowLaneOnly,
}

/// The SDM's bound on `RCP*`/`RSQRT*`: `|Relative Error| ≤ 1.5 ∗ 2^−12`.
///
/// Applied against remu64's result rather than against the unrepresentable
/// exact one. remu64's is the correctly-rounded value, within `2^-24` relative
/// of exact, so the difference between the two denominators is twenty orders of
/// magnitude below the bound and cannot decide a case either way.
const APPROX_RELATIVE_ERROR: f64 = 1.5 * (1.0 / 4096.0);

/// The x87 transcendentals' relative-error bound, and the honest account of
/// what a case gated by it does and does not prove.
///
/// # Why these cannot be compared bit for bit
///
/// The hardware computes `FSIN`, `FCOS`, `F2XM1`, `FYL2X` and the rest in the
/// 80-bit extended format and rounds once at the end. remu64's *register file*
/// is that format now, but its transcendentals are not: `std` has no 80-bit
/// `sin`, `exp_m1`, `log2` or `atan2` to call, so each of these handlers
/// narrows to `f64`, computes, and widens the answer back. There is still no
/// 80-bit intermediate to round from. The two results are not the same number
/// and no amount of care in the handlers will make them one.
///
/// What changed with the register file is that this is now a property of these
/// eight instructions rather than of the whole FPU. Every other arithmetic
/// instruction in `x87.rs` is compared byte for byte.
///
/// # What is therefore compared, and on what authority
///
/// The same split [`Approx`] makes for `RCP*`/`RSQRT*`, for the same reason —
/// the architecture pins part of the answer exactly and declines to pin the
/// rest:
///
/// - a result that is a **NaN, an infinity or a zero** must match **bit for
///   bit**, sign included. Those are the rows of the SDM's special-value table
///   for each of these instructions, they are exactly specified, and they are
///   where an implementation built on a host math library goes wrong — a
///   library NaN is not the x87 QNaN indefinite, and `-0.0` survives `sin` but
///   not a subtraction;
/// - a **finite non-zero** result must agree to within [`TRANSCENDENTAL_BOUND`]
///   relative.
///
/// # What the bound is, and what it does not prove
///
/// It is **not** an SDM figure and it is not derived from one. The SDM's own
/// accuracy claim is about the hardware alone ("accurate to within 1 ulp" of
/// the extended-precision result) and has no counterpart on remu64's side:
/// Rust's `std` documents the precision of `sin`, `exp2`, `log2` and `atan2`
/// as platform-specific and guarantees nothing. Neither operand of this
/// comparison has a contract, so the bound cannot be a proof of one.
///
/// What it is, precisely: a *regression fence*, fixed at roughly a hundred
/// times the double-precision epsilon — wide enough that two correct
/// implementations at different widths pass, narrow enough that a wrong
/// formula, a wrong operand order, a missing `ln 2` divisor or a swapped
/// `ST(0)`/`ST(1)` does not. It says "remu64 is computing the same function the
/// silicon is, over the fuzzer's whole input population". It does **not** say
/// remu64's last bits are right, and no case may be read as saying so. The
/// exactly-specified half above is the part that is proved.
///
/// # Where it is not applied at all
///
/// The bound governs `F2XM1`, `FYL2X`, `FYL2XP1` and `FPATAN` only. The
/// trigonometric reductions — `FSIN`, `FCOS`, `FSINCOS`, `FPTAN` — are gated on
/// their specified rows and nothing else, because for their *values* the host
/// is not a reference: x87 reduces the argument against a 66-bit approximation
/// to pi, so its error grows in proportion to the operand and reaches the
/// leading digit around 2^62. Holding remu64 to that would be requiring it to
/// reproduce a documented inaccuracy. See [`Case::unpinned_slot`] and the
/// roster's own header.
const TRANSCENDENTAL_BOUND: f64 = 128.0 * f64::EPSILON;

/// The absolute floor underneath [`TRANSCENDENTAL_BOUND`]: four times the
/// smallest positive subnormal.
///
/// A relative bound says nothing useful at the very bottom of the exponent
/// range, where the spacing between representable numbers stops shrinking and
/// the only two answers available are "the smallest subnormal" and "zero".
/// Measured, both engines land on both: `FYL2XP1(-2^-1074, -0.5)` is
/// `0.72` smallest-subnormals exactly, which the hardware rounds up to one and
/// remu64 rounds down to zero — because the hardware rounds *once*, out of an
/// 80-bit intermediate, and remu64 rounds at every step of an `f64`
/// computation. `FPATAN` does the same thing the other way round.
///
/// That is the `f64`-versus-80-bit limitation this whole file is built around,
/// arriving at the one place where it can turn a finite result into a zero. It
/// is not a special value and treating it as one would report the stack's width
/// as a bug in a handler, so a disagreement this small between two *finite*
/// results is not a finding.
///
/// The exception is a genuine signed zero: `+0.0` against `-0.0` differs by
/// nothing at all and would pass any floor, and the sign of a zero result *is*
/// specified — `FSIN(-0.0)` is `-0.0`, and an implementation that returns
/// `+0.0` is wrong. [`transcendental_diff`] holds that case out.
const TRANSCENDENTAL_FLOOR: f64 = 4.0 * f64::from_bits(1);

/// One scratch slot holding an x87 transcendental's `m64fp` result, taken out
/// of the byte-for-byte comparison and given [`transcendental_diff`]'s instead.
/// See [`Case::approximate_slot`] and [`Case::unpinned_slot`].
#[derive(Clone, Copy)]
pub struct ApproxSlot {
    /// Offset from the entry RSP, as [`X87_DST`] and friends are given.
    pub offset: i32,
    /// Whether a *finite non-zero* result here is compared at all.
    ///
    /// True for the functions where the host is a reference. False for the
    /// trigonometric ones, where it is not: x87 reduces the argument against a
    /// 66-bit pi and its error grows with the operand without bound, so a value
    /// comparison there measures the host's documented inaccuracy rather than
    /// remu64's correctness. The specified rows — NaN, infinity, zero — are
    /// compared bit for bit either way, because those the host *is* an
    /// authority on.
    pub compare_value: bool,
}

/// The per-element mask a masked vector instruction reads, and — for a gather —
/// the vector index register whose elements decide its addresses.
///
/// # Why this exists at all
///
/// A gather's address is `base + index[i] * scale + disp`, and `index` is a
/// *drawn* vector register. A uniformly random 32-bit index times a scale of 4
/// names an address gigabytes away from the two pages this harness maps, so a
/// gather case built out of an unconstrained draw does not compare a gather: it
/// compares two engines' opinions about an unmapped read, and on the hardware
/// side that is an access violation inside the stub, which takes the test
/// process down.
///
/// So a gather case constrains its index vector *after* the draw. That is not a
/// new mechanism — the harness already does exactly this in two places, and for
/// the same reason: [`Case::cl_max`] rewrites the low byte of RCX so a shift
/// count stays inside the range whose result the SDM defines, and
/// [`Case::implicit_pointer`] rewrites a whole GPR so `MASKMOVDQU`'s invisible
/// destination lands in the shared page. This is the third, one operand class
/// along, and like both of those the constrained value is part of the input
/// handed to *both* engines rather than a rule only one of them obeys.
///
/// # What it shapes, and why each half is needed
///
/// **The mask.** Every masked instruction here reads one bit per element — the
/// element's top bit — and does nothing at all to the elements whose bit is
/// clear. A run whose draws never enabled every element, or never disabled
/// every element, is a run in which "does nothing at all" was never the whole
/// answer; [`MaskTally`] requires both, and [`shape_masked`] forces each on one
/// draw in eight so a case with eight elements does not have to wait for a
/// 1-in-256 coincidence.
///
/// **The index.** [`Vsib::in_range`] masks a drawn index element down to a
/// value whose address lands inside the shared scratch window, so an *enabled*
/// element reads bytes both engines were handed. [`Vsib::out_of_range`] is then
/// OR-ed into every **disabled** element, moving its address into the oracle's
/// second page — which the host has committed and remu64 never maps. That is
/// the architecture's fault-safety rule made observable: a masked-off element
/// is not loaded *at all*, so the correct answer is that nothing happens, and
/// an implementation that reads it anyway does not produce a wrong number, it
/// produces `EmulatorError` and the harness reports "remu64 refused to
/// execute".
#[derive(Clone, Copy)]
pub struct MaskPlan {
    /// Which vector register holds the mask. Must be neither the destination
    /// nor the index: the architecture makes an overlap `#UD` on a gather.
    pub mask_reg: usize,
    /// The mask element width in bits — the same as the destination element
    /// width, which is what decides how many mask bits there are.
    pub elem_bits: u32,
    /// How many elements the instruction actually reads a mask bit for. For the
    /// mixed-width gathers this is the *smaller* of what the destination holds
    /// and what the index vector supplies, so `VPGATHERQD xmm, vm64x, xmm`
    /// reads two and not four.
    pub elems: usize,
    /// The VSIB index vector, for a gather. `None` for the mask-moves, whose
    /// memory operand is an ordinary base-plus-displacement.
    pub vsib: Option<Vsib>,
}

/// The vector index half of a [`MaskPlan`]. See that type's header.
#[derive(Clone, Copy)]
pub struct Vsib {
    /// Which vector register holds the index elements.
    pub index_reg: usize,
    /// The index element width in bits — 32 for the `…D…` forms, 64 for the
    /// `…Q…` ones, and **independent of** [`MaskPlan::elem_bits`].
    pub idx_bits: u32,
    /// Bits of a drawn index element kept for an *enabled* element. Chosen with
    /// the case's scale and displacement so that every address it can produce
    /// is inside the shared scratch window.
    pub in_range: u64,
    /// OR-ed into a **disabled** element's index, moving its address out of the
    /// page remu64 maps. Must exceed [`Vsib::in_range`], so that OR-ing cannot
    /// bring an address back into the window.
    pub out_of_range: u64,
}

/// How a `DIV` or `IDIV` case's drawn operands are constrained **after** the
/// draw, so that `#DE` is architecturally impossible rather than merely
/// unlikely.
///
/// # Why this exists, and why "the stub would fault" was never the whole story
///
/// The eight `CODE64` and six `CODE32` divide rows were once exempted as
/// "faults inside the stub", beside `INT3` and `UD2`. The review took that
/// exemption apart: `INT3` faults on **every** input and no constraint can stop
/// it, while `DIV` faults only on a divisor of zero or a quotient that does not
/// fit — two conditions the harness can rule out before either engine sees the
/// state, exactly as [`Case::cl_max`] rules out an out-of-range shift count and
/// [`Case::pointing`] rules out an unmapped implicit pointer. So the divide
/// rows were moved into the gap list on purpose, and this is what closes them.
///
/// # What it does, and what it therefore takes away
///
/// Two rewrites, both applied to the shared input before it is handed to either
/// engine, so both engines are still given byte-for-byte the same state:
///
/// * **two divisor values are moved, and no others.** A divisor of **zero**
///   becomes 1; it is the only divisor that faults at every dividend. For
///   `IDIV` a divisor of all-ones (that is, `-1`) becomes `-2`, because
///   `INT_MIN / -1` is the one signed quotient that overflows and the dividend
///   the harness would have to constrain instead is drawn. **Every other
///   divisor is handed through exactly as drawn**, sign, magnitude and parity
///   included;
/// * **the dividend's high half is bounded.** For `DIV` it becomes
///   `high % divisor`, which makes the dividend strictly less than
///   `divisor << width` and so the quotient strictly less than `1 << width`.
///   For `IDIV` it becomes the sign extension of the low half, which makes the
///   dividend a `width`-bit signed value whose quotient by anything of
///   magnitude one or more is representable.
///
/// # Exactly what that removes, and exactly what it does not
///
/// From the **divisor**: two values out of `2^width` — 0, and for `IDIV` -1.
/// Nothing else. From the **dividend**: rather more, and it is worth being
/// plain about it. For `DIV` the drawn high half is replaced by a remainder, so
/// the dividend is not uniform over `2^(2 * width)` and every quotient
/// generated fits in `width` bits; for `IDIV` the high half is discarded
/// entirely in favour of a sign extension, so the dividend is a `width`-bit
/// signed value and the `2 * width`-bit dividends the instruction can also take
/// are not reached. Those are the inputs whose answer is `#DE`, and
/// **that half stays uncovered while the arithmetic itself stops being**.
/// This paragraph used to give the reason as *the stub runs in-process, so
/// `#DE` kills the test process rather than failing a case*, and `veh.rs` has
/// made that false: the fault net catches a `#DE` and would report it by name.
/// What is left is a choice rather than a limit — a `.faulting()` `DIV` case is
/// writable now, and nobody has written one.
/// remu64's own `#DE` path is covered hand-written, by
/// `remu64/tests/mul_div_test.rs`'s `test_div_by_zero`.
///
/// # The `VDPPD` lesson, in this constraint
///
/// The constraint used to be `divisor |= 1`, and the paragraph above used to
/// say it removed "precisely the faulting inputs". It did not: forcing the
/// divisor odd removed **every even divisor**, so no `DIV` or `IDIV` case in
/// this suite had ever been given one — no division by 2, 4, 8 or any power of
/// two, which is exactly the divisor class an implementation might shortcut
/// with a shift. That is the `VDPPD` finding in a new place: a constraint that
/// quiets more than it advertises, with a narrower one available.
///
/// The narrower one is what is written above, and three measurements stand
/// behind it rather than an argument.
///
/// * **It is not over-constrained.** Instrumented to print every power-of-two
///   divisor it produces, and run at `REMU64_DIFF_ITERS=20000` over the eight
///   `CODE64` and six `CODE32` divide rows, it produced **25,134** of them —
///   division by 2 at all four widths and both signednesses among them. The
///   same probe under the old `divisor |= 1` produced **0**.
/// * **It is still sufficient.** The whole roster, both bitnesses, at
///   `REMU64_DIFF_ITERS=100000`: `final_forms::the_divides` and
///   `final_forms::the_final_forms_at_bitness_32` both pass, which is 800,000
///   draws of `DIV`/`IDIV` with even divisors included and no `#DE`.
/// * **It is load-bearing.** With the constraint skipped entirely — the whole
///   body of this function, not just the divisor rewrite — `cargo test` does
///   not report a failure: `final_forms::the_divides` exits
///   `STATUS_INTEGER_OVERFLOW` and `the_final_forms_at_bitness_32` exits
///   `STATUS_INTEGER_DIVIDE_BY_ZERO`, which is the stub taking `#DE` in-process
///   in each mode and is exactly the fault the original exemption named.
///
/// Everything else about the operands is still drawn: the divisor keeps every
/// one of its `width` bits except at two values, the low half of the dividend
/// keeps all of them, and for `DIV` the high half keeps whatever a modulo
/// leaves — so the quotient ranges over essentially the whole representable
/// space and both signs reach `IDIV`.
#[derive(Clone, Copy)]
pub struct DivPlan {
    /// Operand width in bits: 8, 16, 32 or 64.
    pub width: u32,
    /// Index of the GPR whose low `width` bits hold the divisor. Never RAX or
    /// RDX, which hold the dividend — [`Case::divides`] refuses those.
    pub divisor: usize,
    /// `IDIV` rather than `DIV`.
    pub signed: bool,
}

/// Apply a [`DivPlan`] to one drawn state. See that type's header for the
/// argument; this is only the arithmetic.
fn constrain_division(plan: &DivPlan, input: &mut X86State) {
    let width = plan.width;
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let sign = 1u64 << (width - 1);

    let mut divisor = input.gpr[plan.divisor] & mask;
    if divisor == 0 {
        // The only divisor that faults at every dividend.
        divisor = 1;
    }
    if plan.signed && divisor == mask {
        // All-ones is -1, and `INT_MIN / -1` is the one signed quotient that
        // does not fit. -2 is the nearest divisor that is not it.
        divisor = mask - 1;
    }
    input.gpr[plan.divisor] = (input.gpr[plan.divisor] & !mask) | divisor;

    // The 8-bit forms divide AX by the operand and put both results in AX, so
    // their "high half" is AH rather than DL. Every wider form is RDX:RAX
    // narrowed to the operand width.
    let low = input.gpr[0] & mask;
    let drawn_high = if width == 8 {
        (input.gpr[0] >> 8) & 0xFF
    } else {
        input.gpr[2] & mask
    };
    let high = if plan.signed {
        if low & sign != 0 { mask } else { 0 }
    } else {
        drawn_high % divisor
    };
    if width == 8 {
        input.gpr[0] = (input.gpr[0] & !0xFF00) | (high << 8);
    } else {
        input.gpr[2] = (input.gpr[2] & !mask) | high;
    }
}

/// Which mask shapes a masked case's draws actually reached.
///
/// Three, and each is a way this family passes without testing anything:
///
/// * **Every element enabled.** The draw on which a gather has to read all of
///   its addresses and a masked store has to write all of its lanes — the one
///   where getting the element count wrong is visible.
/// * **Every element disabled.** The draw on which the answer is that *nothing*
///   happens: the destination keeps its own bits, the memory keeps its own
///   bytes, and — for a gather — the mask register is still cleared to zero.
///   An implementation that treats "no elements" as "nothing to do" and skips
///   the mask write-back is wrong exactly here and nowhere else.
/// * **A mixture.** Without one, "reads the mask per element" and "reads the
///   mask once for the whole vector" are the same instruction.
struct MaskTally {
    name: String,
    elems: usize,
    all_enabled: bool,
    all_disabled: bool,
    mixed: bool,
}

impl MaskTally {
    fn observe(&mut self, enabled: usize) {
        self.all_enabled |= enabled == self.elems;
        self.all_disabled |= enabled == 0;
        self.mixed |= enabled > 0 && enabled < self.elems;
    }

    fn unmet(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut want = |ok: bool, what: &str| {
            if !ok {
                out.push(format!("  {}: {what}", self.name));
            }
        };
        want(
            self.all_enabled,
            "no draw enabled every element, so the full element count was never \
             exercised",
        );
        want(
            self.all_disabled,
            "no draw disabled every element, so the case never saw the input on \
             which the whole architectural answer is that nothing is read or \
             written",
        );
        want(
            self.mixed,
            "no draw mixed enabled and disabled elements, so an implementation \
             that consulted the mask once for the whole vector rather than once \
             per element would have agreed",
        );
        out
    }
}

/// How far from 1.0, in powers of two, a bounded lane's magnitude may stray.
///
/// Chosen so that a **dot product** of four such lanes cannot leave the finite
/// range: at 32 bits a product is under `2^62` and a sum of four under `2^64`,
/// against a format that overflows at `2^128`; at 64 bits the same argument
/// runs at `2^602` against `2^1024`. See [`Case::bounded_float_lanes`].
const BOUNDED_EXPONENT_RANGE: [u32; 2] = [30, 300];

/// Rewrite every lane of every vector register so that it is finite and its
/// magnitude is inside [`BOUNDED_EXPONENT_RANGE`] — see
/// [`Case::bounded_float_lanes`] for why a case would want that.
///
/// Zeros and denormals are left exactly as drawn: a zero exponent stays a zero
/// exponent, so the bottom of the range is still reached. Only the exponents
/// that could make a product overflow, or that name an infinity or a NaN, are
/// moved, and the sign and the mantissa are never touched — so the lane the
/// instruction sees is still the drawn one in every respect that the case is
/// about.
fn bound_float_lanes(lanes: u32, wide: bool, input: &mut X86State) {
    let (mantissa_bits, bias, range) = match lanes {
        32 => (23u32, 127u64, u64::from(BOUNDED_EXPONENT_RANGE[0])),
        64 => (52, 1023, u64::from(BOUNDED_EXPONENT_RANGE[1])),
        other => panic!("bounded lanes are only defined for 32- and 64-bit floats, not {other}"),
    };
    let exponent_mask = (1u64 << (lanes - 1 - mantissa_bits)) - 1;
    let bound = |v: u64| -> u64 {
        let exponent = (v >> mantissa_bits) & exponent_mask;
        if exponent == 0 {
            return v;
        }
        let moved = bias - range + exponent % (2 * range + 1);
        (v & !(exponent_mask << mantissa_bits)) | (moved << mantissa_bits)
    };
    for i in 0..16 {
        for half in 0..if wide { 2 } else { 1 } {
            let reg = if half == 0 {
                &mut input.xmm[i]
            } else {
                &mut input.ymm_hi[i]
            };
            let mut out = 0u128;
            for lane in 0..128 / lanes {
                let v = bound(((*reg >> (lane * lanes)) & element_mask(lanes)) as u64);
                out |= (u128::from(v) & element_mask(lanes)) << (lane * lanes);
            }
            *reg = out;
        }
    }
}

/// Read element `i` of `bits` bits out of a 256-bit vector held as its two
/// 128-bit halves. Elements are numbered from the low half upward, which is the
/// order every masked instruction in this suite numbers them in.
fn vec_element(lo: u128, hi: u128, bits: u32, i: usize) -> u64 {
    let per_half = 128 / bits as usize;
    let half = if i < per_half { lo } else { hi };
    let shift = (i % per_half) * bits as usize;
    ((half >> shift) & element_mask(bits)) as u64
}

/// Write element `i` of `bits` bits back into such a vector.
fn set_vec_element(lo: &mut u128, hi: &mut u128, bits: u32, i: usize, value: u64) {
    let per_half = 128 / bits as usize;
    let half = if i < per_half { lo } else { hi };
    let shift = (i % per_half) * bits as usize;
    let mask = element_mask(bits) << shift;
    *half = (*half & !mask) | (((value as u128) & element_mask(bits)) << shift);
}

fn element_mask(bits: u32) -> u128 {
    (1u128 << bits) - 1
}

/// Constrain one draw's mask and index registers to what [`MaskPlan`] describes,
/// and report how many elements ended up enabled.
///
/// The forced shapes come out of the case's own RNG stream, so they are as
/// reproducible as every other part of the input.
fn shape_masked(plan: &MaskPlan, rng: &mut Rng, input: &mut X86State) -> usize {
    // One draw in eight enables every element and one in eight disables every
    // element. Left to the draw alone, an eight-element mask reaches either end
    // about once in 256 iterations, which a default-length run can miss
    // entirely — and those two ends are precisely where the element count and
    // the "nothing happens" rule live.
    let forced = match rng.below(8) {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    };

    let top = plan.elem_bits - 1;
    let (mut mask_lo, mut mask_hi) = (input.xmm[plan.mask_reg], input.ymm_hi[plan.mask_reg]);
    let mut enabled = 0usize;
    for i in 0..plan.elems {
        let mut v = vec_element(mask_lo, mask_hi, plan.elem_bits, i);
        match forced {
            Some(true) => v |= 1u64 << top,
            Some(false) => v &= !(1u64 << top),
            None => {}
        }
        set_vec_element(&mut mask_lo, &mut mask_hi, plan.elem_bits, i, v);
        if (v >> top) & 1 == 1 {
            enabled += 1;
        }
    }
    input.xmm[plan.mask_reg] = mask_lo;
    input.ymm_hi[plan.mask_reg] = mask_hi;

    if let Some(vsib) = plan.vsib {
        let (mut idx_lo, mut idx_hi) = (input.xmm[vsib.index_reg], input.ymm_hi[vsib.index_reg]);
        for i in 0..plan.elems {
            let bit = vec_element(mask_lo, mask_hi, plan.elem_bits, i) >> top;
            let drawn = vec_element(idx_lo, idx_hi, vsib.idx_bits, i);
            let shaped = (drawn & vsib.in_range) | if bit == 1 { 0 } else { vsib.out_of_range };
            set_vec_element(&mut idx_lo, &mut idx_hi, vsib.idx_bits, i, shaped);
        }
        input.xmm[vsib.index_reg] = idx_lo;
        input.ymm_hi[vsib.index_reg] = idx_hi;
    }

    enabled
}

/// What a packed case has to be shown to have *reached*, over and above
/// producing a result.
///
/// The lane-bleed bug — a carry escaping into the neighbouring lane — is the
/// characteristic packed-arithmetic mistake, and it is invisible unless some
/// draw actually carries out of a lane. Declaring the direction lets the
/// harness check that such a draw happened instead of assuming it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LaneCross {
    /// Only the universal checks apply.
    None,
    /// Some draw must make a lane's unsigned sum overflow its lane.
    Add,
    /// Some draw must make a lane's unsigned difference borrow out of its lane.
    Sub,
}

/// One instruction — or one short straight-line sequence — to fuzz.
pub struct Case {
    pub name: String,
    pub insn: Vec<u8>,
    /// The hardware is asked until it gives the same answer twice.
    ///
    /// Set for every x87 case. One may report the x87 instruction pointer,
    /// which a task switch can erase: an AMD host restores it as zero unless an
    /// exception is pending (measured on a loaded 9950X3D: 20 of 3,000 runs of
    /// two such cases, and none of 300 on an idle one). What the instruction
    /// itself answers repeats.
    repeated: bool,
    /// Flags the SDM defines for this instruction. Bits left out are
    /// architecturally undefined: hardware produces *some* value for them, but
    /// no emulator is wrong for producing a different one, so comparing them
    /// would generate noise instead of findings.
    pub flags: u64,
    /// Operand width, in bits, for the CL-count shift forms. The SDM leaves CF
    /// undefined once the masked count reaches the operand width, and the
    /// count is only known per-draw, so CF drops out of the comparison for
    /// exactly the draws that overshoot.
    pub cf_width: Option<u64>,
    /// Operand width and the bits of CL a **count-driven shift or rotate**
    /// actually reads, for a row whose count is drawn rather than encoded.
    ///
    /// `OF` is the flag this exists for, and it is the one the roster left out
    /// of every CL-count row in the suite. Leaving it out unconditionally is
    /// not caution; it is a hole with a known cost. The SDM defines `OF` at
    /// exactly two counts and the architecture is the same shape for all four
    /// families:
    ///
    /// * **Count 0.** "If the count is 0, the flags are not affected" (`SHL`,
    ///   `SHR`, `SAR`), "a zero-bit rotate does nothing, that is affects no
    ///   flags" (`RCL`, `RCR`), and `IF COUNT = 0 THEN no operation` for the
    ///   double shifts. Every flag survives, `OF` among them.
    /// * **Count 1.** "The OF flag is affected only on 1-bit shifts"; for a
    ///   double shift "for a 1-bit shift, the OF flag is set if a sign change
    ///   occurred". Defined, and only here.
    /// * **Anything else.** "For shifts greater than 1 bit, the OF flag is
    ///   undefined", and the same sentence for the rotates.
    ///
    /// Measured on the host at 8, 16, 32 and 64 bits, entering once with all
    /// six flags clear and once with all six set: at a masked count of 0 —
    /// `CL = 0` and `CL = 32` on a 32-bit operand alike — every flag came out
    /// exactly as it went in; at a count of 1 `OF` followed the architectural
    /// rule; at 2 and at 31 `OF` came out set from a clear input on `SHR`,
    /// `ROL` and `RCL` with no sign change to explain it, which is what
    /// "undefined" looks like from the outside.
    ///
    /// `ae06a7e` is what the hole cost: `execute_shrd`'s `OF` compared
    /// `MSB(dst)` against `MSB(src)` in all three arms, was wrong on every
    /// draw a count of 1 produced, and the suite stayed green for as long as
    /// the roster existed — because the roster said `.defined(CF | PF | ZF |
    /// SF)` and stopped.
    ///
    /// The second field is which bits of CL reach the shift, in the sense
    /// `Roster::sequence`'s `reads` parameter means: `0xFF` for a bare row, and
    /// `0x0F` for the two `shift_cond32.rs` rows whose blob narrows the count
    /// with an `and ecx, 15` first. Getting it wrong in the narrowing direction
    /// only drops draws from the comparison; getting it wrong the other way
    /// would compare `OF` on a draw the architecture leaves it undefined for.
    ///
    /// Two families mask their count further and are still safe here. `RCL` and
    /// `RCR` on byte and word operands take the five-bit count modulo 9 and 17,
    /// so a `CL` of 10 is a rotate by 1 that this rule does not claim — an
    /// under-comparison, never a false one, because 0 and 1 are fixed points of
    /// both moduli.
    pub of_by_count: Option<(u64, u64)>,
    /// Opt-in only for a direct counted subject: at masked zero its input
    /// AF survives. A preamble such as AND may already have undefined AF.
    compare_af_at_zero: bool,
    /// Upper bound on the generated CL, for instructions whose *result* — not
    /// just its flags — the SDM leaves undefined past a certain count. Only
    /// SHLD/SHRD on 16-bit operands need this: their count is masked to 5 bits,
    /// which can exceed the 16-bit operand width.
    pub cl_limit: Option<u64>,
    /// This case is a branch sequence whose witness register says which side
    /// ran, so a mismatch there should be reported as a branch disagreement
    /// rather than as two opaque register values.
    pub branch: bool,
    /// This pairing's direction is fixed by the architecture, so the harness
    /// must *not* expect it to go both ways.
    pub constant: bool,
    /// Lane width, in bits, that this case's vector operands are built around.
    pub lanes: u32,
    /// This case operates on packed lanes of [`Case::lanes`] bits in XMM0, and
    /// is subject to the packed coverage checks.
    pub packed: bool,
    /// The lane-boundary event this case must be shown to have reached.
    pub cross: LaneCross,
    /// This case combines, or selects between, lanes that are **neighbours
    /// inside one operand**, so a draw whose neighbouring lanes happen to be
    /// equal cannot tell a right pairing from a wrong one. See
    /// [`Case::pairs_lanes`].
    pub pairs_lanes: bool,
    /// What the architecture pins about this case's result.
    pub shape: LaneShape,
    /// This case is a string operation: its input needs pointers, a count and a
    /// shaped buffer, and it is subject to the string coverage checks.
    pub string: Option<StringPlan>,
    /// Whether this case's vector operands are drawn as packed integers or as
    /// packed IEEE-754 values.
    pub kind: LaneKind,
    /// This case reads IEEE-754 source operands, so the harness must check it
    /// was actually fed the special classes — NaN, infinity, denormal — as well
    /// as ordinary finite ones.
    ///
    /// Off for a conversion *from* integers, which has no NaN to be fed.
    pub ieee_inputs: bool,
    /// This case reads its vector operands from the scratch page rather than
    /// from a register, so the generated XMM pair has to be planted there —
    /// XMM0's value at [`X87_SRC_A`] and XMM1's at [`X87_SRC_B`].
    ///
    /// x87 needs it because it has no other way to be handed a value at all
    /// (see `x87.rs`). The SSE memory-operand forms need it for a different
    /// reason: `movhps xmm0, [rsp-0x6E0]` and `movhps xmm0, xmm1` are not the
    /// same instruction — the register-source encoding of that opcode is
    /// `MOVHLPS` — so the memory form has to be reached through memory or it is
    /// not reached at all, and the bytes there have to be *drawn* operands
    /// rather than the harness's stack noise for the load to be worth
    /// comparing.
    pub memory_operands: bool,
    /// A register this case addresses memory through **implicitly**, and the
    /// offset from the entry RSP it must be pointed at.
    ///
    /// One instruction in the suite needs this: `MASKMOVDQU`, whose destination
    /// is `DS:(E)DI` and appears in no operand. A drawn RDI would name an
    /// address in neither engine's mapped memory, and on the hardware side that
    /// is not a failed comparison but an access violation inside the stub,
    /// which takes the test process down. So the pointer is part of the input,
    /// fixed here and handed to both engines like every other part of it.
    pub implicit_pointer: Option<(usize, i32)>,
    /// This case's result is 256 bits, so the oracle must transfer and compare
    /// the upper half of every vector register. See `avx.rs`.
    pub wide: bool,
    /// This case runs in `EngineMode::Mode32` on remu64 and through the
    /// compatibility-mode excursion on the hardware. Eight GPRs, eight XMMs and
    /// EFLAGS, compared 32 bits wide. See `bcd.rs` and `oracle::Mode32Oracle`.
    pub mode32: bool,
    /// This case is one of the BCD adjusts, and is subject to the coverage
    /// checks that say which of its two branches its inputs actually reached.
    pub bcd: Option<BcdReach>,
    /// This case is one of the decode-divergence cases, and declares the input
    /// condition its draws have to have reached. See `decode.rs`.
    pub reach: Option<Mode32Reach>,
    /// This case computes an *approximation* whose value the architecture does
    /// not pin, so its destination is compared under the SDM's error bound
    /// rather than bit for bit. See [`Approx`].
    pub approx: Option<Approx>,
    /// Scratch slots this case stores a transcendental's `m64fp` result into,
    /// compared under [`TRANSCENDENTAL_BOUND`] rather than byte for byte.
    /// Every other byte of the page stays exact. See [`Case::approximate_slot`].
    pub approx_slots: Vec<ApproxSlot>,
    /// Offsets into the compared window where a save must report MXCSR_MASK.
    /// Both full u32s are checked against their respective CPU profiles.
    saved_mask_slots: Vec<usize>,
    /// The `CMP*` predicate this case selects, if it is one of that family.
    /// `finish` requires every family that appears in a run to have appeared
    /// with all eight. See [`predicate_cases`].
    pub predicate: Option<PredicateUse>,
    /// The MXCSR both engines run this case under. See [`Case::rounding`].
    pub mxcsr: u32,
    /// This case is one of the FMA forms, and declares the operand roles the
    /// harness cannot read off the encoding. See [`FmaReach`].
    pub fma: Option<FmaReach>,
    /// This case reads a per-element vector mask, and — if it is a gather — a
    /// vector index whose elements have to be constrained after the draw. See
    /// [`MaskPlan`].
    pub masked: Option<MaskPlan>,
    /// This case's vector lanes are constrained after the draw to finite values
    /// that cannot overflow, because its result on a NaN or an infinity is not
    /// something the architecture pins. See [`Case::bounded_float_lanes`].
    pub bounded_lanes: bool,
    /// This case is a `DIV` or `IDIV`, and its operands are constrained after
    /// the draw so that `#DE` cannot happen. See [`DivPlan`].
    pub divide: Option<DivPlan>,
    /// **This case is expected to fault on both engines**, and what is compared
    /// is the pair of refusals rather than a pair of states. See
    /// [`Case::faulting`] and `faults.rs`.
    pub faults: bool,
    /// A data-fault row with a single independently known failing byte may
    /// require more than "both refused". Never inferred from either answer.
    fault_byte: Option<(remu64::AccessKind, u64)>,
    /// Windows of the drawn scratch stack this case **zeroes** after the draw
    /// and before either engine sees them, as `(offset from the entry RSP,
    /// width in bytes)`. See [`Case::zeroing`].
    pub zeroed: Vec<(i32, usize)>,
    /// This case is an integer ALU form, and declares which of the flag rules
    /// it compares its draws have to have exercised both answers of. See
    /// [`IntReach`].
    pub integer: Option<IntReach>,
    /// This case's behaviour is selected by an operand it is **handed** — a
    /// shift count, a `BEXTR` control, a `BZHI` index — and it declares which
    /// classes of that operand its draws have to have reached. See
    /// [`SelectorReach`].
    pub selector: Option<SelectorReach>,
    /// RFLAGS bits forced set after the draw. See [`Case::pin_rflags`].
    pub flags_set: u64,
    /// RFLAGS bits forced clear after the draw. See [`Case::pin_rflags`].
    pub flags_clear: u64,
    /// GPR slots forced after the draw, as `(index into X86State::gpr, value)`.
    /// See [`Case::pin_gpr`].
    pub gpr_pins: Vec<(usize, u64)>,
    /// Additional Mode32 inputs after (never instead of) the ordinary draws.
    /// Only CL and CF are pinned; other registers and the window stay drawn.
    cl_cf_tail: &'static [(u8, bool)],
    /// Both engines run this case's bytes between an `FRSTOR` of a drawn x87
    /// image and an `FNSAVE`, so an instruction that reads or writes the x87
    /// registers (MMX, above all) can be a case's whole blob. See
    /// `x87_image.rs`.
    pub x87_image: bool,
    /// The image holds an unmasked invalid-operation exception, pending, so
    /// the instruction takes #MF before it does anything. See
    /// [`Case::x87_pending`].
    pub x87_pending: bool,
}

impl Case {
    pub fn new(name: impl Into<String>, insn: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            insn,
            flags: ARITH_FLAGS,
            cf_width: None,
            of_by_count: None,
            compare_af_at_zero: false,
            cl_limit: None,
            branch: false,
            constant: false,
            lanes: DEFAULT_LANES,
            packed: false,
            cross: LaneCross::None,
            pairs_lanes: false,
            shape: LaneShape::Free,
            string: None,
            kind: LaneKind::Int,
            ieee_inputs: false,
            memory_operands: false,
            implicit_pointer: None,
            repeated: false,
            wide: false,
            mode32: false,
            bcd: None,
            reach: None,
            approx: None,
            approx_slots: Vec::new(),
            saved_mask_slots: Vec::new(),
            predicate: None,
            mxcsr: MXCSR_DEFAULT,
            fma: None,
            masked: None,
            bounded_lanes: false,
            divide: None,
            faults: false,
            fault_byte: None,
            zeroed: Vec::new(),
            integer: None,
            selector: None,
            flags_set: 0,
            flags_clear: 0,
            gpr_pins: Vec::new(),
            cl_cf_tail: &[],
            x87_image: false,
            x87_pending: false,
        }
    }

    /// Declare the flag rules this integer case's draws have to have reached
    /// both answers of, and whether it reads CF as an operand.
    ///
    /// See [`IntReach`] for why one-sided flag coverage is the shape of this
    /// project's founding bug rather than a cosmetic gap.
    pub fn integer(mut self, reach: IntReach) -> Self {
        self.integer = Some(reach);
        self
    }

    /// Declare a written MXCSR_MASK at byte 28 of this RSP-relative save area.
    fn with_saved_mask(mut self, area: i32) -> Self {
        let at = (STACK_OFF - STACK_LO) as i64 + i64::from(area) + 28;
        assert!((0..=(STACK_HI - STACK_LO - 4) as i64).contains(&at));
        self.saved_mask_slots.push(at as usize);
        self
    }

    /// Declare the classes of the **operand that selects this case's
    /// behaviour** — a shift count, a `BEXTR` control, a `BZHI` index — that
    /// its draws have to have reached.
    ///
    /// Only a case whose selector is *drawn* can carry this. A count that is an
    /// immediate in the encoding lands in the same class on every draw, so a
    /// tally over it would restate the constant rather than measure the run;
    /// what those rows pin is pinned at assembly time and is the subject of the
    /// roster they sit in. See [`SelectorReach`].
    pub fn selector(mut self, reach: SelectorReach) -> Self {
        assert!(
            reach.classes != 0,
            "{}: a selector declaration that claims no class at all is a tally with nothing in it; leave it off instead",
            self.name
        );
        assert!(
            reach.reads != 0,
            "{}: a selector the instruction reads no bits of cannot land in any class",
            self.name
        );
        self.selector = Some(reach);
        self
    }

    /// Zero `width` bytes of the drawn scratch stack at `offset` from the entry
    /// RSP, after the draw and before either engine is handed it.
    ///
    /// The fourth post-draw constraint, and the same shape as the other three
    /// — [`Case::cl_max`], [`Case::implicit_pointer`] and [`DivPlan`]: the
    /// harness narrows what was drawn *once*, in one place, and hands the
    /// narrowed thing to both engines, so the constraint cannot make them
    /// disagree about their input.
    ///
    /// It exists so a case can be a **single instruction** and still control a
    /// structure that instruction reads out of memory. `faults.rs`'s `IRET`
    /// cases need a null CS in the frame; expressing that as a `mov` in front
    /// of the `IRET` works and is what they did first, but it makes the `IRET`
    /// row *sequence-only* coverage in the census — scaffolding rather than a
    /// case's own subject — over a preamble that is not part of the thing being
    /// tested. As a constraint the blob is the instruction and nothing else.
    ///
    /// Zeroing rather than planting an arbitrary value, because that is what
    /// the one caller needs and a wider knob would be an invitation to smuggle
    /// input shaping into a place the report cannot see. `describe_input` does
    /// not print the stack.
    pub fn zeroing(mut self, offset: i32, width: usize) -> Self {
        assert!(
            (STACK_OFF as i32 + offset) >= STACK_LO as i32
                && (STACK_OFF as i32 + offset) as usize + width <= STACK_HI,
            "a zeroed window must be inside the compared stack window"
        );
        self.zeroed.push((offset, width));
        self
    }

    /// Force `set` bits of RFLAGS on and `clear` bits off after the draw.
    ///
    /// Same shape as [`Case::zeroing`]: the harness narrows once and hands
    /// the narrowed state to both engines. `INTO` must see OF on every draw
    /// or it is a NOP; a 16-bit `Jcc` must see its condition on every draw
    /// or the taken-path truncation is not architectural.
    pub fn pin_rflags(mut self, set: u64, clear: u64) -> Self {
        self.flags_set |= set;
        self.flags_clear |= clear;
        self
    }

    /// Force `X86State::gpr[index]` after the draw. `LOOP` needs a non-zero
    /// counter to take; `JCXZ` needs a zero one; `JMP r/m16` needs a 16-bit
    /// target that is unmapped (zero).
    pub fn pin_gpr(mut self, index: usize, value: u64) -> Self {
        assert!(index < 16, "gpr index {index} is not a register");
        self.gpr_pins.push((index, value));
        self
    }

    /// A case whose subject **must fault on both engines**, and whose
    /// comparison is that pair of refusals.
    ///
    /// It exists because a fault inside the stub no longer takes the process
    /// down: `veh.rs` installs a vectored handler that names the exception and
    /// resumes at the stub's recovery pad, so "the hardware refused this
    /// encoding" is now a value the harness can hold beside remu64's `Err`.
    /// Before that it was a crash, which is why the seven encodings this
    /// unlocks spent so long behind an exemption whose reason was about the
    /// harness rather than about them.
    ///
    /// **The declaration is checked in both directions**, in `finish`: a case
    /// that declares `.faulting()` and whose draws did not all fault is a case
    /// whose subject is not what its name says, and a case that faulted
    /// without declaring it is a failure — the net reports, it does not
    /// forgive. There is no arm in which a fault is quietly ignored.
    ///
    /// The subject has to fault **architecturally**, not merely usually. That
    /// is `DivPlan`'s rule read backwards: `faults.rs`'s `IRET` cases plant a
    /// null CS in the frame rather than trusting the drawn stack noise to be
    /// an invalid selector, for exactly the reason `DivPlan` shapes a divisor
    /// rather than hoping it is non-zero.
    pub fn faulting(mut self) -> Self {
        // The net is armed around both `NativeOracle::run` and
        // `Mode32Oracle::run`. A Mode32 `.faulting()` case is how the 16-bit
        // near-branch residue and `INTO` are compared: both engines refuse
        // on every draw.
        self.faults = true;
        self
    }

    fn faulting_at(self, kind: remu64::AccessKind, address: u64) -> Self {
        Self {
            fault_byte: Some((kind, address)),
            ..self.faulting()
        }
    }

    /// A case that runs in 32-bit mode on both engines: `EngineMode::Mode32` on
    /// remu64, a compatibility-mode excursion on the hardware.
    ///
    /// `insn` must have been assembled — and verified — at bitness 32; see
    /// [`asm32`] and `bcd::verify32`. Assembling it at 64 would hand both
    /// engines bytes that decode as something other than the case's name, and
    /// they would agree about it.
    pub fn mode32(name: impl Into<String>, insn: Vec<u8>) -> Self {
        Self {
            mode32: true,
            ..Self::new(name, insn)
        }
    }

    /// Declare which of the BCD coverage conditions apply to this case.
    pub fn bcd(mut self, reach: BcdReach) -> Self {
        self.bcd = Some(reach);
        self
    }

    /// Declare the input condition a decode-divergence case's draws must reach.
    pub fn reaching(mut self, reach: Mode32Reach) -> Self {
        self.reach = Some(reach);
        self
    }

    /// Declare that this case's destination holds an approximation the
    /// architecture bounds rather than specifies. See [`Approx`].
    pub fn approximate(mut self, approx: Approx) -> Self {
        self.approx = Some(approx);
        self
    }

    /// Declare that this case stores a transcendental's result as an `m64fp` at
    /// `offset` from the entry RSP: its specified rows (NaN, infinity, zero)
    /// are compared bit for bit and its finite value under
    /// [`TRANSCENDENTAL_BOUND`], instead of the eight bytes being compared
    /// byte for byte.
    ///
    /// Only those eight. The rest of the scratch page — every other slot the
    /// sequence stores, and every byte it should not have touched — stays under
    /// the exact byte-for-byte comparison, so a case that declares one
    /// approximate slot has *not* declared itself approximate.
    pub fn approximate_slot(mut self, offset: i32) -> Self {
        self.approx_slots.push(ApproxSlot {
            offset,
            compare_value: true,
        });
        self
    }

    /// As [`Self::approximate_slot`], but the *finite* value is not compared at
    /// all — only the rows the architecture specifies. For the trigonometric
    /// reductions, whose values the host is not a reference for; see
    /// [`ApproxSlot::compare_value`].
    pub fn unpinned_slot(mut self, offset: i32) -> Self {
        self.approx_slots.push(ApproxSlot {
            offset,
            compare_value: false,
        });
        self
    }

    /// Declare which predicate of which compare family this case selects.
    /// Normally reached through [`predicate_cases`] rather than called
    /// directly.
    pub fn predicate(mut self, family: &'static str, imm: u32) -> Self {
        self.predicate = Some(PredicateUse { family, imm });
        self
    }

    /// Declare the operand roles of an FMA form, and with them the four input
    /// conditions its draws have to have reached. See [`FmaReach`].
    pub fn fma(mut self, reach: FmaReach) -> Self {
        self.fma = Some(reach);
        self
    }

    /// Declare that this case reads a per-element vector mask, and constrain its
    /// mask — and, for a gather, its vector index — accordingly. See
    /// [`MaskPlan`].
    pub fn masked(mut self, plan: MaskPlan) -> Self {
        // A 32-bit excursion transfers the low 128 bits of eight XMM registers
        // and no YMM upper half at all, so a Mode32 plan that reached above bit
        // 127 would shape a register neither engine was handed — and
        // `assert_mode32_expressible` would then refuse the state. Checked here,
        // once, rather than discovered as a panic inside the run.
        if self.mode32 {
            let mask_bits = plan.elems * plan.elem_bits as usize;
            let index_bits = plan.vsib.map_or(0, |v| plan.elems * v.idx_bits as usize);
            assert!(
                mask_bits <= 128 && index_bits <= 128,
                "{}: a Mode32 masked case must keep its mask ({mask_bits} bits) \
                 and its vector index ({index_bits} bits) inside the low 128, \
                 which is all a compatibility-mode excursion carries",
                self.name
            );
        }
        self.masked = Some(plan);
        self
    }

    /// Constrain every drawn vector lane to a **finite** value whose magnitude
    /// cannot make this case's arithmetic overflow, and stop demanding that the
    /// IEEE special classes were fed in.
    ///
    /// **Almost nothing may use this**, and what it costs is stated rather than
    /// glossed: a case that takes it is no longer testing what the instruction
    /// does with a NaN, an infinity or an overflow, which for every other
    /// floating-point family in this suite is the most valuable part of the
    /// input distribution. It exists for one family — the **dot products** —
    /// and for a reason that is a property of the architecture rather than of
    /// this harness.
    ///
    /// `DPPS`/`DPPD` reduce four products through a fixed add tree, and on a
    /// NaN the answer is **not pinned by the architecture**. The SDM's own
    /// pseudocode names one `Temp4` and writes it to every selected element;
    /// this silicon writes two different NaNs into one destination, so the
    /// silicon and the specification disagree — `sse_conversion.rs`'s
    /// `dot_product` says so in as many words — and comparing the two bit for
    /// bit would pin remu64 to this CPU's tie-break rather than to the
    /// architecture. What *is* pinned is every finite result, which is what a
    /// bounded case compares.
    ///
    /// **The split is the low 64-bit half against the high half**, and that is
    /// measured rather than inferred. Two earlier readings of it — through
    /// rounding differences, and then as "element 0 against elements 2 and 3" —
    /// were both artefacts of the immediates those cases used; `dpps xmm imm
    /// 0x7D`'s low nibble `D` does not select element 1, which is what made the
    /// second reading look elementwise. The probe that settles it feeds two
    /// QNaNs with **distinct payloads**, so which half received which is read
    /// off the answer instead of deduced:
    ///
    /// ```text
    /// Temp1 = [QNaN(..AA), 0, QNaN(..BB), 0]  →  Temp2 = QNaN(..AA), Temp3 = QNaN(..BB)
    ///
    /// imm=0xFF   host   = [7fc000aa, 7fc000aa, 7fc000bb, 7fc000bb]
    ///            remu64 = [7fc000aa, 7fc000aa, 7fc000aa, 7fc000aa]
    ///
    /// swapped (QB low, QA high)
    ///            host   = [7fc000bb, 7fc000bb, 7fc000aa, 7fc000aa]
    ///            remu64 = [7fc000bb, 7fc000bb, 7fc000bb, 7fc000bb]
    /// ```
    ///
    /// The low half receives `Temp2 + Temp3` and the high half `Temp3 + Temp2`;
    /// x86 `ADDPS` returns the *first* source's NaN, so each half carries the
    /// payload of the half-sum named first for it. Swapping the payloads swaps
    /// the halves, which is the falsification test and it did not falsify.
    /// **remu64 is the one following the SDM here**, and that is why this
    /// constraint is a bound on the input rather than a hole in the comparison:
    /// what it declines to compare is the one value the manual and the silicon
    /// disagree about, not a value remu64 gets wrong.
    ///
    /// Zeros and denormals still arrive as drawn; see [`bound_float_lanes`].
    pub fn bounded_float_lanes(mut self) -> Self {
        self.bounded_lanes = true;
        // The `FloatTally` demands that a NaN, an infinity and a denormal all
        // reached the instruction, and this constraint makes two of the three
        // impossible. Leaving the flag set would fail the run for doing exactly
        // what the case asked for.
        self.ieee_inputs = false;
        self
    }

    /// Run this case with MXCSR's rounding-control field set to `rc`.
    ///
    /// Cases that request a directed mode check it against native hardware;
    /// otherwise the harness leaves its default at nearest-even.
    pub fn rounding(mut self, rc: u32) -> Self {
        self.mxcsr = (MXCSR_DEFAULT & !0x6000) | (rc << 13);
        self
    }

    /// A string case that runs in 32-bit mode on both engines.
    ///
    /// The plan's `mode32` flag is what makes this different from
    /// [`Case::string`] at address size 32: there, a `0x67` prefix selects the
    /// address size against a 64-bit default; here the bytes carry no prefix at
    /// all and the *mode* is what makes them address-size 32. Those are
    /// different code paths in remu64 and different instructions on the wire.
    pub fn string_mode32(name: impl Into<String>, insn: Vec<u8>, plan: StringPlan) -> Self {
        Self {
            string: Some(plan),
            ..Self::mode32(name, insn)
        }
    }

    /// A string case: the instruction walks memory a number of times its input
    /// state decides. See `strings.rs`.
    pub fn string(name: impl Into<String>, insn: Vec<u8>, plan: StringPlan) -> Self {
        Self {
            string: Some(plan),
            ..Self::new(name, insn)
        }
    }

    /// A packed case over lanes of `lanes` bits, writing XMM0.
    ///
    /// The flag mask stays at the full arithmetic set even though no packed
    /// integer instruction writes a flag. Both engines are handed the same
    /// incoming flags, so comparing all six turns the default into a check that
    /// the instruction *preserved* them — the failure mode where an emulator
    /// routes a packed op through its integer ALU helper and quietly updates ZF.
    pub fn packed(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Self {
        Self {
            packed: true,
            lanes,
            ..Self::new(name, insn)
        }
    }

    /// A packed case over IEEE-754 lanes of `lanes` bits, writing XMM0.
    ///
    /// Same coverage discipline as [`Case::packed`], plus the requirement that
    /// the special classes actually reached the instruction: see
    /// [`Case::ieee_inputs`].
    pub fn float(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Self {
        Self {
            kind: LaneKind::Float,
            ieee_inputs: true,
            ..Self::packed(name, lanes, insn)
        }
    }

    /// IEEE-754 sources of `lanes` bits, but a result that is not a packed XMM
    /// value — a GPR, or the flags. Same operand-class discipline, none of the
    /// packed result checks, which read XMM0.
    pub fn float_to_gpr(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Self {
        Self {
            kind: LaneKind::Float,
            ieee_inputs: true,
            lanes,
            ..Self::new(name, insn)
        }
    }

    /// IEEE-754 sources of `lanes` bits whose result is **memory**: the store
    /// direction of the half-moves, and the non-temporal stores.
    ///
    /// [`Case::float_to_gpr`]'s shape, for the same reason — the packed result
    /// checks read XMM0, and a store never writes it. Declaring them would
    /// assert something about a register the instruction leaves alone, and pass
    /// for a reason unconnected to the store. What checks these is the
    /// byte-for-byte scratch-page comparison every case already gets, against a
    /// page refilled with fresh noise each iteration: a store of the wrong
    /// width, to the wrong address, or of the wrong half all land there.
    pub fn float_to_memory(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Self {
        Self::float_to_gpr(name, lanes, insn)
    }

    /// An x87 sequence: IEEE-754 operands of `lanes` bits, planted in the
    /// scratch page at [`X87_SRC_A`] and [`X87_SRC_B`] because x87 reads its
    /// operands from memory rather than from a register.
    pub fn x87(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Self {
        Self {
            kind: LaneKind::Float,
            ieee_inputs: true,
            memory_operands: true,
            repeated: true,
            lanes,
            ..Self::new(name, insn)
        }
    }

    /// The same one mode down: an x87 sequence assembled at bitness 32 and run
    /// through the compatibility-mode excursion.
    ///
    /// x87 is mode-independent in the SDM and shared in remu64, which is
    /// exactly why the `CODE32` rows for it were the largest block of the
    /// census's residue and *not* twin-covered: their `CODE64` twins are
    /// covered only as scaffolding inside a sequence, and the twin rule
    /// refuses to compose with that. So the rows have to be run in this mode,
    /// and they are — see `x87_mode32.rs`.
    pub fn x87_mode32(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Self {
        Self {
            mode32: true,
            ..Self::x87(name, lanes, insn)
        }
    }

    /// Declare that this case reads a vector operand out of the scratch page,
    /// so the drawn XMM pair is planted at [`X87_SRC_A`] and [`X87_SRC_B`].
    /// See [`Case::memory_operands`].
    pub fn from_memory(mut self) -> Self {
        self.memory_operands = true;
        self
    }

    /// Point `reg` at `offset` bytes from the entry RSP for every draw, for an
    /// instruction that addresses memory through a register no operand names.
    /// See [`Case::implicit_pointer`].
    pub fn pointing(mut self, reg: usize, offset: i32) -> Self {
        self.implicit_pointer = Some((reg, offset));
        self
    }

    /// Run this case between an `FRSTOR` of a drawn x87 image and an `FNSAVE`
    /// into the compared scratch page. See [`Case::x87_image`] and
    /// `x87_image.rs`. 64-bit only.
    pub fn x87_image(mut self) -> Self {
        self.x87_image = true;
        self
    }

    /// Run this case on an x87 image with an unmasked invalid-operation
    /// exception pending, and require both engines to refuse it on every draw:
    /// the host with `FLOAT_INVALID_OPERATION`, remu64 with its #MF. A waiting
    /// instruction (every MMX one) takes the pending exception before it
    /// reads an operand (task MMX 1.3).
    pub fn x87_pending(mut self) -> Self {
        self.x87_image = true;
        self.x87_pending = true;
        self.faults = true;
        self
    }

    /// The image of [`Case::x87_pending`], for an instruction that must **not**
    /// take the pending exception: it completes on both engines, and the
    /// `FNSAVE` after it stores the exception still pending.
    pub fn x87_pending_untaken(mut self) -> Self {
        self.x87_image = true;
        self.x87_pending = true;
        self
    }

    /// The bytes both engines execute: the case's own, or those wrapped in
    /// the x87 image transfer. The census records [`Case::insn`], never these.
    pub fn executed(&self) -> Vec<u8> {
        if self.x87_image {
            x87_image::wrap(&self.insn)
        } else {
            self.insn.clone()
        }
    }

    /// Declare that this case's result occupies all 256 bits of a YMM register,
    /// so the oracle transfers and compares the upper half too.
    pub fn wide(mut self) -> Self {
        self.wide = true;
        self
    }

    /// Draw integer operands, and do not demand the IEEE special classes were
    /// fed in — for an instruction whose *sources* are integers even though its
    /// result is a float.
    pub fn integer_sources(mut self) -> Self {
        self.kind = LaneKind::Int;
        self.ieee_inputs = false;
        self
    }

    /// Declare the lane-boundary event this case exists to probe.
    pub fn crossing(mut self, cross: LaneCross) -> Self {
        self.cross = cross;
        self
    }

    /// Declare that this case pairs each lane with its *neighbour inside the
    /// same operand* — the SSE3 horizontal adds and subtracts, and the
    /// duplicating moves, which is the whole of what this exists for.
    ///
    /// The two standing packed checks do not reach this. They ask whether the
    /// *result* varied and whether its lanes differed from each other, and a
    /// wrong pairing satisfies both: `HADDPS` on `[a,a,a,a]` and `[b,b,b,b]`
    /// gives `[2a,2a,2b,2b]` whichever neighbour it added, and that result both
    /// varies across draws and has unequal lanes. `MOVSHDUP` and `MOVSLDUP` are
    /// worse — on a source whose lanes come in equal pairs they are the same
    /// instruction, and the mnemonics differ by one letter.
    ///
    /// So this asks the stronger question the family needs: was there a draw in
    /// which every lane of XMM0 differed from every other, every lane of XMM1
    /// likewise, and the two registers differed? On such a draw a swapped pair,
    /// a swapped half — the destination's sums written high instead of low —
    /// and a duplication of the wrong element each move a result lane, and the
    /// bit-for-bit comparison against the hardware then decides it.
    pub fn pairs_lanes(mut self) -> Self {
        self.pairs_lanes = true;
        self
    }

    /// Set the lane width this case's operands and its divergence report are
    /// structured around, for a case built through [`Case::new`] or
    /// [`Case::mode32`] rather than through [`Case::packed`] or [`Case::float`].
    ///
    /// It changes what `lane_diff` prints and what [`Case::bounded_float_lanes`]
    /// treats as one lane; it does **not** turn on the packed coverage checks,
    /// which is exactly why a store or a Mode32 case wants it.
    pub fn lane_width(mut self, lanes: u32) -> Self {
        self.lanes = lanes;
        self
    }

    /// Declare what the architecture pins about this case's result.
    pub fn shaped(mut self, shape: LaneShape) -> Self {
        self.shape = shape;
        self
    }

    /// Restrict the comparison to the flags this instruction actually defines.
    pub fn defined(mut self, flags: u64) -> Self {
        self.flags = flags;
        self
    }

    /// Mark this as a shift whose count comes from CL, over an operand of
    /// `width` bits.
    pub fn cl_shift(mut self, width: u64) -> Self {
        self.cf_width = Some(width);
        self
    }

    /// Mark this as a shift or rotate whose count is **drawn** rather than
    /// encoded, over an operand of `width` bits, of which `reads` bits of CL
    /// reach the instruction.
    ///
    /// This is what puts `OF` back into the comparison on the draws the
    /// architecture defines it for — see [`Case::of_by_count`] for the rule and
    /// for the bug the roster's unconditional exclusion hid. It is deliberately
    /// the same mechanism as [`Case::cl_shift`], evaluated in the same
    /// [`Case::flags_for`], because a second per-draw flag mask computed
    /// somewhere else is how the two would drift apart.
    pub fn of_by_count(mut self, width: u64, reads: u64) -> Self {
        assert!(
            matches!(width, 8 | 16 | 32 | 64),
            "{}: a counted shift is 8, 16, 32 or 64 bits wide, not {width}",
            self.name
        );
        assert!(
            reads & 1 != 0,
            "{}: a count of 1 is unreachable when bit 0 of CL never reaches the instruction, so this row could never compare OF and the builder would silently do nothing",
            self.name
        );
        self.of_by_count = Some((width, reads));
        self
    }

    fn with_direct_shift_af(mut self) -> Self {
        assert!(matches!(self.of_by_count, Some((_, 0xff))));
        self.compare_af_at_zero = true;
        self
    }

    /// Keep the generated CL at or below `max`.
    pub fn cl_max(mut self, max: u64) -> Self {
        // `run_mode32_case` does not honour `cl_limit` — only `run_case` does —
        // so accepting this on a Mode32 case would be a builder method that
        // silently does nothing, which is the defect this directory hunts
        // rather than one it should ship. Found by the shift/CMOV wave, which
        // wanted it for two 16-bit double-shift rows and worked around it by
        // masking inside the blob instead. Refuse loudly until somebody either
        // teaches `run_mode32_case` the same trick or decides not to.
        assert!(
            !self.mode32,
            "{}: `cl_max` is not honoured for a Mode32 case — `run_mode32_case` \
             ignores `cl_limit`. Constrain the count inside the blob instead, \
             the way `shift_cond32.rs` does, or teach the Mode32 path to apply \
             it; do not set a limit that will not be applied.",
            self.name
        );
        self.cl_limit = Some(max);
        self
    }

    /// Constrain this case's drawn operands so that a divide cannot `#DE`.
    /// See [`DivPlan`] for the whole argument.
    ///
    /// Unlike [`Case::cl_max`] this **is** honoured in 32-bit mode, applied
    /// after the narrowing so that what it writes stays inside the subset a
    /// compatibility-mode excursion can carry. A builder that silently did
    /// nothing in one of the two modes is the defect `cl_max` refuses loudly,
    /// and the divide rows are a gap at both bitnesses.
    pub fn divides(mut self, plan: DivPlan) -> Self {
        assert!(
            matches!(plan.width, 8 | 16 | 32 | 64),
            "{}: a divide is 8, 16, 32 or 64 bits wide, not {}",
            self.name,
            plan.width
        );
        assert!(
            !matches!(plan.divisor, 0 | 2),
            "{}: the divisor register must be neither RAX nor RDX — those hold \
             the dividend, and constraining one of them would rewrite the very \
             value the constraint is computed from",
            self.name
        );
        assert!(
            plan.divisor != 4,
            "{}: the divisor register must not be RSP — the harness hands both \
             engines the stack pointer it allocated, and overwriting it would \
             point the case at unmapped memory",
            self.name
        );
        self.divide = Some(plan);
        self
    }

    /// Mark this as a branch sequence — see [`WITNESS_REG`].
    pub fn branch(mut self) -> Self {
        self.branch = true;
        self
    }

    /// Declare that the architecture pins this pairing's direction.
    pub fn constant(mut self) -> Self {
        self.constant = true;
        self
    }

    /// Mode32 hardware can report only 32 bits. In long mode compare all
    /// 64 bits, including RCX, RSI and RDI after an empty addr32 REP: the
    /// independently selected replay profile now gives those halves meaning.
    fn gpr_mask(&self) -> u64 {
        if self.mode32 {
            u64::from(u32::MAX)
        } else {
            u64::MAX
        }
    }

    /// Flags worth comparing for one particular input.
    fn flags_for(&self, input: &X86State) -> u64 {
        let mut flags = match self.cf_width {
            Some(width) => {
                let mask = if width == 64 { 0x3F } else { 0x1F };
                let count = input.gpr[1] & 0xFF & mask;
                if count >= width {
                    self.flags & !CF
                } else {
                    self.flags
                }
            }
            None => self.flags,
        };
        // A counted shift's or rotate's OF, which the architecture pins at two
        // counts and leaves undefined everywhere else. See [`Case::of_by_count`]
        // for the SDM sentences and the host measurement behind each of the
        // three arms.
        //
        // This adds OF rather than assuming the row declared it, so a roster
        // that keeps writing `.defined(CF | PF | ZF | SF)` for the family — the
        // shape that let `ae06a7e` through — still gets the flag compared.
        if let Some((width, reads)) = self.of_by_count {
            let mask = if width == 64 { 0x3F } else { 0x1F };
            match input.gpr[1] & 0xFF & reads & mask {
                0 if self.compare_af_at_zero => flags |= OF | AF,
                0 | 1 => flags |= OF,
                _ => flags &= !OF,
            }
        }
        flags
    }
}

/// Assemble a single instruction at address 0. Non-RIP-relative only — see the
/// module header.
pub fn asm(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    f(&mut a).expect("encode instruction under test");
    a.assemble(0).expect("assemble instruction under test")
}

/// Assemble a single instruction at address 0 **as 32-bit code**.
///
/// Separate from [`asm`] rather than a parameter on it, because the choice is
/// not a detail: the same mnemonic can encode differently at the two bitnesses
/// and the same bytes can decode as different instructions, so a Mode32 case
/// built with the 64-bit assembler is the one way this design fails silently.
/// Every caller pairs this with `bcd::verify32`, which decodes the result back
/// at bitness 32 and checks it is what the case says it is.
pub fn asm32(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(32).expect("32-bit assembler init");
    f(&mut a).expect("encode 32-bit instruction under test");
    a.assemble(0)
        .expect("assemble 32-bit instruction under test")
}

/// Disassemble the whole blob, not just its first instruction — a branch case is
/// several instructions and the failing one is rarely the first. Long padding
/// runs are elided so the report stays readable.
fn disasm(case: &Case) -> String {
    const SHOWN: usize = 6;
    let bytes = &case.insn;
    // At the wrong bitness these bytes are a different instruction, or none at
    // all: `27` is DAA in 32-bit code and #UD in 64-bit. A divergence report
    // that named the wrong instruction would send the reader after the wrong
    // bug.
    let bitness = if case.mode32 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, bytes, 0, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    let mut parts: Vec<String> = Vec::new();
    let mut elided = 0usize;

    while decoder.can_decode() {
        let insn = decoder.decode();
        if parts.len() >= SHOWN {
            elided += 1;
            continue;
        }
        let mut text = String::new();
        formatter.format(&insn, &mut text);
        parts.push(text);
    }
    if elided > 0 {
        parts.push(format!("... +{elided} more"));
    }
    parts.join("; ")
}

pub struct Harness {
    oracle: NativeOracle,
    /// The 32-bit-mode oracle, built on first use. It allocates two more pages
    /// below 4 GiB and its far jump is only safe on a host that
    /// `mode32::host_supports_mode32` has vouched for, so a harness that runs no
    /// Mode32 case never builds one.
    mode32: Option<Mode32Oracle>,
    #[cfg(target_env = "msvc")]
    fixed_whp: Option<(fixed_whp::WhpWorker, std::ops::Range<u32>)>,
    #[cfg(target_env = "msvc")]
    fixed_addr16: Option<veh::FixedWorker>,
    #[cfg(target_env = "msvc")]
    fixed_branch: Option<veh::FixedWorker>,
    seed: u64,
    iters: usize,
    failures: Vec<String>,
    comparisons: usize,
    /// Per branch case, how often the *hardware* went each way. A case that only
    /// ever goes one way agrees with remu64 for free, so this is what stops a
    /// branch case from passing without having tested a branch.
    branch_sides: Vec<BranchTally>,
    /// The same idea for packed cases: what the hardware was actually made to
    /// do, so a case cannot pass by never having been given an input that could
    /// separate a right implementation from a wrong one.
    packed_reach: Vec<PackedTally>,
    /// And for string cases, where the thing that has to be reached is a set of
    /// *termination* behaviours rather than a set of values.
    string_reach: Vec<StringTally>,
    /// And for floating-point cases, where it is a set of operand *classes*.
    float_reach: Vec<FloatTally>,
    /// And for the BCD adjusts, where it is a set of *input* conditions: which
    /// side of each of the instruction's own branches its draws reached.
    bcd_reach: Vec<BcdTally>,
    /// And for the decode-divergence cases, where it is one two-sided input
    /// condition per case. See [`Mode32Reach`].
    mode32_reach: Vec<Mode32Tally>,
    /// And for the `CMP*` families, where what has to be reached is not a draw
    /// at all but a *roster*: every one of the eight predicates. Unlike every
    /// other tally here this is a property of the cases handed to the harness
    /// rather than of the values they saw, which is exactly why it needs
    /// checking — nothing about running one predicate 20,000 times reveals that
    /// the other seven were never assembled.
    predicate_reach: Vec<PredicateUse>,
    /// And for the FMA forms, where what has to be reached is a set of operand
    /// *relations* — three values that differ, a negative addend, a dirty
    /// destination, two unequal addend lanes. See [`FmaTally`].
    fma_reach: Vec<FmaTally>,
    /// And for the masked vector forms — the gathers and the mask-moves — where
    /// what has to be reached is a set of mask *shapes*: every element enabled,
    /// every element disabled, and a mixture. See [`MaskTally`].
    mask_reach: Vec<MaskTally>,
    /// And for the faulting cases, where what has to be reached is the fault
    /// itself — on **both** engines, on **every** draw. See [`FaultTally`].
    fault_reach: Vec<FaultTally>,
    /// And for the integer ALU forms, where what has to be reached is the set
    /// of **flag answers** the SDM states as separate rules — and, for the
    /// carry-reading forms, an incoming CF that was actually set. This is the
    /// integer counterpart of [`Harness::float_reach`], and the half of the
    /// oracle the ADC carry-out story in the module header happened in. See
    /// [`IntReach`].
    int_reach: Vec<IntTally>,
    /// And for the shift, rotate and bit-manipulation forms, where what has to
    /// be reached is not an answer at all but an **input**: the operand that
    /// selects which of the instruction's separately-stated rules applies. See
    /// [`SelectorReach`].
    selector_reach: Vec<SelectorTally>,
}

struct BranchTally {
    name: String,
    taken: usize,
    not_taken: usize,
    constant: bool,
}

/// What a `.faulting()` case's draws actually did — on **both** sides, and at
/// **one** place.
///
/// The per-draw check in `fault_divergence` already fails a draw on which one
/// engine refused and the other did not, so a tally that only counted refusals
/// could never fail while the run was otherwise green — a check that cannot
/// fail is worse than no check, because it reads like one. What this holds
/// that the per-draw check cannot is the pair `(exception code, offset)`:
///
/// * every draw runs **the same stub bytes**, so a case that faults for the
///   reason it claims faults at the same byte with the same code on every
///   draw. More than one pair means the case is faulting for more than one
///   reason and only one of them is the one in its name;
/// * and when they do differ the message names every pair, so a case whose
///   blob has a preamble can be read against the disassembly to see *which*
///   instruction refused. The `XRSTOR` case is nine stores and an `XRSTOR64`,
///   and "it faulted" is otherwise equally consistent with a store to an
///   address the case got wrong.
///
/// The refusal counts are kept anyway, because when they *are* unequal the
/// message needs to say which side fell short: "the host stopped faulting" and
/// "remu64 stopped refusing" are opposite findings.
struct FaultTally {
    name: String,
    draws: usize,
    host_faulted: usize,
    remu_refused: usize,
    /// Keep one actual capture for each distinct code and site. Absolute PCs
    /// are witnesses, not equality keys for a relative in-stub site.
    host_faults: std::collections::BTreeMap<(u32, FaultSite), veh::HostFault>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum FaultSite {
    StubOffset(u64),
    Outside(u64),
}

impl FaultSite {
    fn from_capture(f: &veh::HostFault) -> Self {
        if f.in_stub {
            Self::StubOffset(f.offset)
        } else {
            Self::Outside(f.address)
        }
    }
}

fn fault_evidence(f: &veh::HostFault) -> String {
    let site = match FaultSite::from_capture(f) {
        FaultSite::StubOffset(n) => format!("stub_offset={n:#x}"),
        FaultSite::Outside(_) => "outside_stub".to_string(),
    };
    let mut text = format!(
        "code={:#010x} ExceptionAddress={:#x} RIP={:#x} {site}",
        f.code, f.address, f.rip
    );
    // Only AV parameters have this interpretation here. Do not substitute
    // the instruction PC for a missing data address. Address zero is valid
    // evidence, not the sentinel for missing parameters.
    if f.code == 0xc000_0005 {
        use std::fmt::Write as _;
        if let Some(a) = f.access {
            let name = match a.kind {
                0 | 1 | 8 => a.name(),
                _ => "unknown",
            };
            write!(
                text,
                " access={name}({}) data_address={:#x}",
                a.kind, a.address
            )
            .unwrap();
        } else {
            text.push_str(" access=unreported");
        }
    }
    text
}

// Called after the native observer is disarmed, never from exception dispatch.
// Write straight to the runner's stderr so an unfinished libtest suite need
// not reach Harness::finish for the first captured event to be visible.
fn write_native_witness(
    out: &mut impl std::io::Write,
    context: std::fmt::Arguments<'_>,
    f: &veh::HostFault,
) -> std::io::Result<()> {
    writeln!(out, "differential-native: {context} {}", fault_evidence(f))?;
    out.flush()
}

/// The verdict for a draw the fault net had something to say about — the
/// faulting cases' comparison, and the report for an *un*declared fault.
///
/// **This is deliberately not part of [`compare`], and must not become part of
/// it.** `compare` pits two captured states against each other; a stub that
/// faulted has no captured state, so there is nothing for it to be handed. The
/// two functions answer different questions about different evidence and the
/// one thing that would make either of them worse is merging them.
fn apply_pins(case: &Case, input: &mut X86State) {
    input.rflags |= case.flags_set;
    input.rflags &= !case.flags_clear;
    for &(i, v) in &case.gpr_pins {
        input.gpr[i] = v;
    }
}

/// A case run on an x87 image that faulted must have left the x87 state as
/// the image loaded it, on both engines: TOP and which registers are in use.
/// An MMX instruction reads every operand (or, for a store, writes it) before
/// it enters the MMX state, so a fault on the operand comes first (task MMX
/// 1.3); the host's state is read from the fault's `CONTEXT`, remu64's from
/// the engine the error stopped.
fn x87_left_as_found(
    planted: Option<(u8, u8)>,
    host: Option<veh::HostFault>,
    remu: Option<&remu64::EmulatorError>,
) -> Option<String> {
    let (top, tags) = planted?;
    host?;
    remu?;
    let (fsw, ftw) = veh::last_x87()?;
    let native = (((fsw >> 11) & 7) as u8, ftw);
    let emulated = remu::last_x87_at_error();
    (native != (top, tags) || emulated != Some((top, tags))).then(|| {
        format!(
            "  the x87 state at the fault: loaded TOP {top} tags {tags:08b}; native TOP {} tags {:08b}; remu64 {emulated:?}",
            native.0, native.1
        )
    })
}

fn fault_divergence(
    case: &Case,
    host: Option<veh::HostFault>,
    remu: Option<&remu64::EmulatorError>,
) -> Option<String> {
    match (case.faults, host, remu) {
        // The undeclared fault: the case is not about faulting, and the
        // hardware faulted anyway. Before the net this was the process dying
        // with no case name, no iteration and no other test's result; it is a
        // failure either way, and the only thing that changed is that it is
        // now a legible one.
        (false, Some(f), _) => Some(format!(
            "  undeclared native fault: {} ({})\n  remu64 {}",
            fault_evidence(&f),
            f.name(),
            match remu {
                Some(e) => format!("refused it too: {e:?}"),
                None => "completed the instruction".to_string(),
            }
        )),
        (false, None, _) => None,
        (true, Some(f), Some(e)) if case.x87_pending => {
            let native_ok = f.code == 0xC000_0090;
            let guest_ok = matches!(e,
                remu64::EmulatorError::FaultsInUserMode(why) if why.contains("#MF"));
            (!(native_ok && guest_ok)).then(|| {
                format!(
                    "  expected #MF from the pending invalid operation; native {} ({}); remu64 {e:?}",
                    fault_evidence(&f),
                    f.name()
                )
            })
        }
        (true, Some(f), Some(e)) => {
            use remu64::{AccessKind, EmulatorError};
            // An unpinned row (e.g. privilege or alignment) promises only
            // two refusals. Its exception is not necessarily a page fault.
            let (kind, address) = case.fault_byte?;
            let raw = match kind {
                AccessKind::Read => 0,
                AccessKind::Write => 1,
                AccessKind::Fetch => 8,
            };
            let expected = veh::HostAccess { kind: raw, address };
            let native_ok = f.code == 0xc000_0005 && f.access == Some(expected);
            let guest_ok = matches!(e,
                EmulatorError::UnmappedMemory { address: a, kind: k, .. }
                | EmulatorError::PermissionDenied { address: a, kind: k, .. }
                if (*k, *a) == (kind, address));
            (!(native_ok && guest_ok)).then(|| {
                format!(
                    "  expected {kind} at {address:#x}; native {}; remu64 {e:?}",
                    fault_evidence(&f)
                )
            })
        }

        (true, Some(f), None) => Some(format!(
            "  the hardware refused this encoding: {} ({}) but remu64 returned a state",
            fault_evidence(&f),
            f.name()
        )),
        (true, None, Some(e)) => Some(format!(
            "  the hardware executed this encoding and remu64 refused it: {e:?}"
        )),
        (true, None, None) => Some(
            "  neither engine refused this encoding, and the case declares that \
             both must. A `.faulting()` case whose subject is conditional on \
             the draw is not a faulting case."
                .to_string(),
        ),
    }
}

#[test]
fn native_fault_report_preserves_two_address_spaces_and_independent_rip() {
    let external = veh::HostFault {
        code: 0xc0000005,
        in_stub: false,
        offset: 0x431,
        address: 0x431,
        rip: 0x432,
        rcx: 0,
        rsi: 0,
        rdi: 0,
        rax: 0,
        rsp: None,
        eflags: 0,
        access: None,
        cs: 0,
        ss: 0,
    };
    let inside = veh::HostFault {
        in_stub: true,
        address: 0x40100431,
        ..external
    };
    let mut tally = std::collections::BTreeMap::new();
    for f in [external, inside, external] {
        tally
            .entry((f.code, FaultSite::from_capture(&f)))
            .or_insert(f);
        let mut emitted = Vec::new();
        write_native_witness(&mut emitted, format_args!("fixture"), &f).unwrap();
        let text = std::str::from_utf8(&emitted).unwrap();
        let mut case = Case::new("fixture", vec![0x90]);
        for declared in [false, true] {
            case.faults = declared;
            let report = fault_divergence(&case, Some(f), None)
                .expect("native refusal, emulation succeeded");
            for output in [text, &report] {
                assert!(output.contains(&format!("ExceptionAddress={:#x}", f.address)));
                assert!(output.contains("RIP=0x432"));
                assert_eq!(output.contains("stub_offset=0x431"), f.in_stub);
                assert_eq!(output.contains("outside_stub"), !f.in_stub);
            }
        }
    }
    assert_eq!(tally.len(), 2);
}

struct PackedTally {
    name: String,
    lanes: u32,
    cross: LaneCross,
    shape: LaneShape,
    /// Distinct hardware results, capped — two is all the check needs and
    /// keeping every result of a 200k-iteration run would be pointless.
    results: HashSet<u128>,
    /// Some draw produced a result whose lanes were not all equal to each other.
    mixed_lanes: bool,
    /// Some draw reached the lane-boundary event the case declared.
    crossed: bool,
    /// The case declared that it pairs neighbouring lanes. See
    /// [`Case::pairs_lanes`].
    pairs_lanes: bool,
    /// Some draw had pairwise-distinct lanes in both operands, and two operands
    /// that differed — the input on which a mis-paired neighbour shows.
    distinct_lanes: bool,
}

/// What a string case was actually seen doing, as opposed to what its name says
/// it does.
///
/// A string case run only ever with a count of one, or only ever forwards, or
/// only ever over data that never matched, agrees with the hardware without
/// having tested the loop, the direction flag or the early exit — the three
/// things that make a string operation different from the single instruction it
/// otherwise is.
struct StringTally {
    name: String,
    plan: StringPlan,
    /// A count of zero was drawn, so "if the count is zero, do nothing" was
    /// exercised rather than assumed.
    zero_count: bool,
    /// A count above one was drawn, so a per-iteration mistake had somewhere to
    /// show.
    long_count: bool,
    forward: bool,
    backward: bool,
    /// Some draw stopped with the count still above zero.
    early_exit: bool,
    /// Some draw started above zero and ran the count out.
    ran_to_end: bool,
    /// Some draw left the scratch page different from how it found it.
    touched: bool,
}

/// What classes of IEEE-754 operand a float case was actually handed.
///
/// The SDM writes a separate rule for each of these, and an implementation gets
/// them wrong independently of getting ordinary arithmetic right — Rust's
/// `f32::max` disagrees with MAXPS only on NaN and signed zero, and a
/// float-to-integer conversion disagrees with CVTPS2DQ only outside the
/// representable range. A case never handed a NaN has not tested NaN
/// propagation, however many draws it ran.
struct FloatTally {
    name: String,
    lanes: u32,
    nan: bool,
    infinity: bool,
    denormal: bool,
    /// Some draw where every source lane was an ordinary finite number, so the
    /// case was not *only* exercised on specials.
    all_finite: bool,
}

/// The operand roles of an FMA form, and with them the four ways such a case
/// can pass without having tested anything.
///
/// The harness cannot read these off the encoding: `132`, `213` and `231`
/// differ only in which of the three registers is the addend and which two
/// multiply, and nothing in the assembled bytes tells this file which is which.
/// So the case declares it, and the declaration is then *used* — every
/// condition below is a condition on the addend or on the destination, and
/// naming the wrong register makes the tally check the wrong thing rather than
/// silently checking nothing.
///
/// Like [`PackedTally`] and [`FloatTally`], this reads the drawn registers by
/// index and so assumes the case names `xmm0`, `xmm1` and `xmm2` — which every
/// case in `fma.rs` does, and which is the operand shape that whole file exists
/// to use. It also assumes the case is `.wide()`, since the upper-half
/// conditions cannot be met otherwise.
#[derive(Clone, Copy)]
pub struct FmaReach {
    /// Which XMM register holds the addend: 1 for source 2 (the `132` forms),
    /// 2 for source 3 (`213`), 0 for the destination (`231`).
    pub addend: usize,
    /// A scalar form, whose bits above lane 0 come from the destination.
    pub scalar: bool,
    /// `VFMADDSUB`/`VFMSUBADD`, whose even and odd lanes do opposite things.
    pub alternating: bool,
}

/// Which of [`FmaReach`]'s conditions an FMA case's draws actually reached.
///
/// Four claims, each of which is a way this family passes for free:
///
/// * **Three distinct sources.** The three operand orders are the same
///   instruction whenever two of the three operands hold the same value, so a
///   run in which they never differ agrees with the hardware whichever order
///   remu64 computed.
/// * **A negative addend.** `+(a·b) − c` and `−(a·b) − c` differ only in the
///   product's sign, and `madd` and `msub` only in the addend's; a roster of
///   positive inputs cannot separate `nmsub` — which is `−(a·b) − c` — from
///   `−((a·b) − c)`, which is a different function.
/// * **A dirty upper lane before a scalar write.** The scalar forms take
///   `DEST[127:64]` from the destination and zero `DEST[255:128]`. A
///   destination whose upper bits are already what the answer should be cannot
///   distinguish writing them from leaving them alone.
/// * **Addends that differ between the even and odd lane.** `VFMADDSUB` and
///   `VFMSUBADD` are each other, and both are `VFMADD`, on any draw where the
///   addend's two lanes hold the same value or where it is zero.
struct FmaTally {
    name: String,
    lanes: u32,
    reach: FmaReach,
    three_distinct: bool,
    negative_addend: bool,
    dirty_upper: bool,
    alternating_lanes: bool,
}

impl FmaTally {
    /// An ordinary negative number: not a zero, not an infinity, not a NaN.
    /// Only those separate `msub` from `madd` by their sign — a NaN
    /// propagates whatever the operation is, and `-0` added is `+0`'s answer
    /// under every mode but one.
    fn negative_finite(v: u64, lanes: u32) -> bool {
        v >> (lanes - 1) == 1
            && !lane_is_nan(v, lanes)
            && !lane_is_inf(v, lanes)
            && v & (lane_mask(lanes) >> 1) != 0
    }

    fn ordinary(v: u64, lanes: u32) -> bool {
        !lane_is_nan(v, lanes) && !lane_is_inf(v, lanes) && v & (lane_mask(lanes) >> 1) != 0
    }

    fn observe(&mut self, input: &X86State) {
        let lane = |reg: usize, i: u32| lane_of(input.xmm[reg], self.lanes, i);
        let (a, b, c) = (lane(0, 0), lane(1, 0), lane(2, 0));
        self.three_distinct |= a != b && b != c && a != c;

        let addend = lane(self.reach.addend, 0);
        self.negative_addend |= Self::negative_finite(addend, self.lanes);

        // The destination's bits above lane 0, which a scalar form must carry
        // through unchanged, *and* its upper 128, which it must zero. Both in
        // the same draw, because the two halves of that rule are one claim: a
        // scalar form that wrote the merged bits correctly and left bits
        // 255:128 alone is as wrong as one that did neither.
        self.dirty_upper |= input.xmm[0] >> self.lanes != 0 && input.ymm_hi[0] != 0;

        let (even, odd) = (lane(self.reach.addend, 0), lane(self.reach.addend, 1));
        self.alternating_lanes |=
            even != odd && Self::ordinary(even, self.lanes) && Self::ordinary(odd, self.lanes);
    }

    fn unmet(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut want = |ok: bool, what: &str| {
            if !ok {
                out.push(format!("  {}: {what}", self.name));
            }
        };
        want(
            self.three_distinct,
            "no draw gave the three source operands three different values, so \
             an implementation that used the wrong operand order would have \
             produced the same answer",
        );
        want(
            self.negative_addend,
            "no draw supplied an ordinary negative addend, so nothing \
             separated adding the addend from subtracting it",
        );
        if self.reach.scalar {
            want(
                self.dirty_upper,
                "no draw had non-zero bits both above lane 0 and above bit 127 \
                 in the destination, so an implementation that zeroed the \
                 merged bits — or left the destination's upper 128 alone — \
                 would have passed",
            );
        }
        if self.reach.alternating {
            want(
                self.alternating_lanes,
                "no draw gave the addend two different ordinary values in its \
                 low two lanes, so nothing separated ADDSUB from SUBADD, or \
                 either of them from a plain multiply-add",
            );
        }
        out
    }
}

/// The flag answers an integer case's draws have to have produced, and the
/// input condition they have to have arrived under.
///
/// Every flag an instruction's **Flags Affected** section names is a rule the
/// SDM states on its own — "CF is set if the operation generated a carry out of
/// the most-significant bit", "ZF is set if the result is zero", "OF is set if
/// the sign of the result differs from the signs of both operands" — and each
/// is its own line in a handler. A run in which one of those flags came out the
/// **same way on every draw** compared that rule against a single answer, and an
/// implementation that hard-wired the flag to that answer would have agreed on
/// every comparison this file made. That is the ADC carry-out story in the
/// module header stated generally: the bug was a carry-*out*, and what let it
/// live through a whole passing suite was that nothing ever made the carry-out
/// differ.
///
/// This is the integer half of what [`FloatTally`] does for the FP half, and it
/// is the half the founding bug happened in.
#[derive(Clone, Copy)]
pub struct IntReach {
    /// The subset of the case's defined flags whose value this case's
    /// arithmetic actually **computes**, and which therefore have to have been
    /// seen both set and clear.
    ///
    /// A subset rather than the whole set, because part of the roster has flags
    /// the architecture pins: `AND`, `OR`, `XOR` and `TEST` are specified to
    /// **clear** CF and OF, so those two have exactly one architecturally
    /// correct answer and demanding both would be demanding a violation of the
    /// SDM. They stay in [`Case::defined`] — a handler that set them is a
    /// divergence — they are just not two-sided.
    ///
    /// `finish` checks `two_sided ⊆ defined`, so a case cannot claim to have
    /// reached both answers of a flag it does not even compare.
    pub two_sided: u64,
    /// This case reads the incoming CF as an **operand** — `ADC`, `SBB`, and
    /// the rotate-through-carry forms — so the draws have to have arrived with
    /// it both set and clear. With CF clear on every draw `ADC` *is* `ADD` and
    /// `SBB` *is* `SUB`, and the run tested a different instruction from the
    /// one in the case's name.
    pub carry_in: bool,
}

/// Which of [`IntReach`]'s conditions an integer case's draws actually reached.
///
/// Two accumulators and no per-flag fields: the flags are a bitmask already, so
/// "seen set" and "seen clear" are one OR each, and the report is the two masks
/// subtracted from what was asked for. Anything a case declares two-sided and
/// that is missing from either mask is a rule this run compared against one
/// answer.
struct IntTally {
    name: String,
    reach: IntReach,
    /// What the case compares at all, so `unmet` can refuse a `two_sided` that
    /// names a flag outside it.
    defined: u64,
    draws: usize,
    /// The flags the **hardware** produced set at least once, and clear at
    /// least once. Read off `native`, not off remu64: the point is what the
    /// draws reached, and the hardware is what this file treats as the truth
    /// about that.
    seen_set: u64,
    seen_clear: u64,
    cf_in_set: bool,
    cf_in_clear: bool,
}

/// The six arithmetic flags with their names, for the report.
const FLAG_NAMES: [(u64, &str); 6] = [
    (CF, "CF"),
    (PF, "PF"),
    (AF, "AF"),
    (ZF, "ZF"),
    (SF, "SF"),
    (OF, "OF"),
];

impl IntTally {
    fn observe(&mut self, input: &X86State, native: &X86State) {
        self.draws += 1;
        self.seen_set |= native.rflags & self.reach.two_sided;
        self.seen_clear |= !native.rflags & self.reach.two_sided;
        if input.rflags & CF != 0 {
            self.cf_in_set = true;
        } else {
            self.cf_in_clear = true;
        }
    }

    fn unmet(&self) -> Vec<String> {
        let mut out = Vec::new();
        let stray = self.reach.two_sided & !self.defined;
        if stray != 0 {
            let names: Vec<&str> = FLAG_NAMES
                .iter()
                .filter(|(bit, _)| stray & bit != 0)
                .map(|(_, n)| *n)
                .collect();
            out.push(format!(
                "  {}: claims to reach both answers of {} — which it does not \
                 compare at all, so reaching them proves nothing",
                self.name,
                names.join("|")
            ));
        }
        for (bit, name) in FLAG_NAMES {
            if self.reach.two_sided & bit == 0 {
                continue;
            }
            let missing = if self.seen_set & bit == 0 {
                Some("set")
            } else if self.seen_clear & bit == 0 {
                Some("clear")
            } else {
                None
            };
            if let Some(answer) = missing {
                out.push(format!(
                    "  {}: {name} never came out {answer} in {} draw(s), so the \
                     rule that decides it was compared against one answer and an \
                     implementation that hard-wired {name} to the other would \
                     have passed",
                    self.name, self.draws,
                ));
            }
        }
        if self.reach.carry_in {
            if !self.cf_in_set {
                out.push(format!(
                    "  {}: no draw arrived with CF set, so the incoming carry \
                     was never an operand and this case ran as its carry-free \
                     sibling",
                    self.name
                ));
            }
            if !self.cf_in_clear {
                out.push(format!(
                    "  {}: every draw arrived with CF set, so nothing showed \
                     that the incoming carry is read rather than assumed",
                    self.name
                ));
            }
        }
        out
    }
}

/// The **input class** a shift's or a bit-manipulation's selecting operand has
/// to have landed in.
///
/// Every other reach tally in this file asks what the *result* did — which flag
/// came out set, which lane carried a NaN, which way a branch went. This one
/// asks what the engine was **handed**, because for a shift and for the BMI
/// extractions the architecture states its rules over the operand that selects
/// the behaviour rather than over the answer it produces. A count of zero is not
/// an edge of the shift rule, it is a *different rule* — the SDM says the flags
/// are unaffected — and an implementation that recomputed them from the
/// unchanged result agrees with the hardware on every draw that never used a
/// zero count. The same holds for the masking of the count, for `BEXTR`'s
/// length-zero and width-clamp regimes, and for `BZHI`'s index at or past the
/// operand size, which is the rule remu64 had backwards while a hand-written
/// test agreed with it.
///
/// So the unit here is a class of *input*, and what a row claims is that its
/// draws actually reached it. Passing without reaching it is empty agreement:
/// the two implementations were never handed the value that tells them apart.
///
/// # What is deliberately not a class
///
/// **A drawn count of 1.** The only thing the SDM states separately about a
/// count of 1 is that OF is defined there and undefined at every other count.
/// A row whose count is *drawn* therefore cannot compare OF at all — it does
/// not know at assembly time which draws will be the ones where OF means
/// something — so demanding that it reach a count of 1 would be demanding an
/// input whose rule the row does not compare, which is exactly the defect
/// [`IntTally`]'s stray check refuses. The rule is pinned instead by the fixed
/// `D0`/`D1` rows, which know their count is 1 and declare OF for it:
/// `shift_cond_forms::count_one_forms` and its `SHIFT_1` mask.
///
/// **An all-zero or an all-ones `PDEP`/`PEXT` mask.** Neither is a rule the SDM
/// states on its own; both are consequences of the single loop in the Operation
/// section, and `bmi_forms.rs`'s own header already argues that they are the
/// two mask values that separate nothing — with an all-ones mask both
/// instructions are the identity and with an all-zero mask both produce zero,
/// so neither even separates `PDEP` from `PEXT`. What does separate them is a
/// sparse irregular mask, and that is fixed by construction in four rows rather
/// than waited for.
#[derive(Clone, Copy)]
pub struct SelectorReach {
    /// How to read the selecting operand, and therefore which rules apply.
    pub kind: SelectorKind,
    /// The operand width in bits the rules are stated against.
    pub width: u64,
    /// The general register the selector is drawn out of, as an index into
    /// [`X86State::gpr`].
    pub reg: usize,
    /// The bits of that register the subject instruction can actually see:
    /// `0xFF` for a `CL` count, the operand width for a register-count form,
    /// and narrowed further where the blob masks the register first (`and
    /// ecx,15`). A class outside what these bits allow can never arrive and is
    /// reported as unmet, which is why the argument for subtracting one belongs
    /// at the declaration rather than here.
    pub reads: u64,
    /// Which of the classes below this row's draws have to have reached.
    pub classes: u32,
}

/// Which family of rules a [`SelectorReach`]'s operand is read under.
#[derive(Clone, Copy)]
pub enum SelectorKind {
    /// A shift or rotate count: masked to five bits, or six for a 64-bit
    /// operand.
    Count,
    /// A `BEXTR` control word: a start in bits 7:0, a length in bits 15:8, and
    /// nothing above bit 15.
    BextrControl,
    /// A `BZHI` index: bits 7:0 of the source, and nothing above.
    BzhiIndex,
}

/// The masked count was **zero**, where the SDM makes the instruction a no-op
/// and leaves every flag alone.
pub const SEL_COUNT_ZERO: u32 = 1 << 0;
/// The drawn count had a bit **above the count mask**, so the architecture's
/// `& 0x1F` (or `& 0x3F`) actually changed it.
pub const SEL_COUNT_MASKED: u32 = 1 << 1;
/// The masked count was **non-zero and below the operand width**: the side of
/// the boundary [`SEL_COUNT_PAST_WIDTH`] is the other side of.
///
/// Not "exactly width − 1". The SDM states a *predicate* — is the count at or
/// past the operand size — and the two answers of that predicate are the two
/// classes; the particular value width − 1 is boundary-value convention rather
/// than a rule the manual names, and demanding it turned out to cost an order
/// of magnitude in draws. See the note on [`SEL_COUNT_PAST_WIDTH`].
pub const SEL_COUNT_BELOW_WIDTH: u32 = 1 << 2;
/// The masked count reached or passed the **operand width**, where a shift
/// stops defining CF and shifts the operand entirely out, and a rotate reduces
/// the count a second time — modulo the width, or modulo the width plus one for
/// RCL and RCR.
///
/// This and [`SEL_COUNT_BELOW_WIDTH`] are the two answers of one rule and are
/// claimed together. An earlier draft asked for the exact value width − 1 as
/// the other side instead, and the first honest run refused it: no 8-bit row in
/// `shift_cond32.rs` reached a masked count of exactly 7 in 320 draws, because
/// `gen_value`'s edge table has no low byte congruent to 7 modulo 32 and
/// neither do its near-misses, which leaves only the two uniform branches and
/// about one draw in two hundred. Buying that one value would have cost a
/// twelvefold rise in `DEFAULT_ITERS` for a number the SDM never names.
pub const SEL_COUNT_PAST_WIDTH: u32 = 1 << 3;
/// A `BEXTR` control whose **length field was zero**, where the result is zero
/// whatever the source held.
pub const SEL_BEXTR_LENGTH_ZERO: u32 = 1 << 4;
/// A `BEXTR` control that asked for a field **entirely inside** the operand —
/// the answer of the width clamp where the clamp does not bite.
pub const SEL_BEXTR_UNCLAMPED: u32 = 1 << 5;
/// A `BEXTR` control whose start was inside the operand but whose **start plus
/// length ran past** it, so the extraction stops at the width.
pub const SEL_BEXTR_CLAMPED: u32 = 1 << 6;
/// A `BEXTR` control whose **start was at or beyond the operand width**, where
/// the same clamp leaves nothing to extract.
pub const SEL_BEXTR_START_PAST_WIDTH: u32 = 1 << 7;
/// A `BEXTR` control carrying **non-zero bits above bit 15**, which the
/// architecture reads as no part of either field.
pub const SEL_BEXTR_HIGH_BITS: u32 = 1 << 8;
/// A `BZHI` index **inside** the operand width, where CF comes out clear and
/// the high bits are zeroed.
pub const SEL_INDEX_INSIDE_WIDTH: u32 = 1 << 9;
/// A `BZHI` index **at or beyond** the operand width, where the value is left
/// alone and CF is **set**.
pub const SEL_INDEX_PAST_WIDTH: u32 = 1 << 10;
/// A `BZHI` source carrying **non-zero bits above bit 7**, which the index is
/// not read from.
pub const SEL_INDEX_HIGH_BITS: u32 = 1 << 11;

/// Every selector class, with the rule it is and what never reaching it would
/// let an implementation get away with.
///
/// One row per class and one rule per row: each entry is a sentence the SDM
/// states on its own, not a restatement of another entry under a second name.
const SELECTOR_CLASSES: [(u32, &str, &str); 12] = [
    (
        SEL_COUNT_ZERO,
        "a masked count of zero",
        "the SDM states separately that a zero count affects no flags at all, so an implementation that recomputed them from the unchanged result would have agreed on every draw",
    ),
    (
        SEL_COUNT_MASKED,
        "a count with a bit above the count mask",
        "the SDM states the count is masked to five bits, or six for a 64-bit operand, and a run whose counts all fit the mask never applied it",
    ),
    (
        SEL_COUNT_BELOW_WIDTH,
        "a non-zero masked count below the operand width",
        "that is the other answer of the rule that turns at the operand width — a count the architecture applies exactly as it stands — so a run that only ever landed at or past the width compared that rule against one of its two answers",
    ),
    (
        SEL_COUNT_PAST_WIDTH,
        "a masked count at or past the operand width",
        "the SDM states a separate rule there for each family — a shift stops defining CF and shifts the operand out entirely, a rotate reduces the count again modulo the width, and RCL and RCR modulo the width plus one — so an implementation that only ever handled counts below the width would have agreed on every draw",
    ),
    (
        SEL_BEXTR_LENGTH_ZERO,
        "a control whose length field is zero",
        "the SDM makes the result zero there whatever the source held, and an implementation that extracted one bit instead of none would have agreed on every other draw",
    ),
    (
        SEL_BEXTR_UNCLAMPED,
        "a control asking for a field wholly inside the operand",
        "that is the answer of the width clamp where the clamp does not bite, and a run that only ever clamped compared the rule against one of its two answers",
    ),
    (
        SEL_BEXTR_CLAMPED,
        "a control whose start plus length runs past the operand width",
        "the SDM extracts only up to the last bit of the operand, so an implementation that read past the width, or that answered zero instead of a short field, would have agreed on every draw that stayed inside",
    ),
    (
        SEL_BEXTR_START_PAST_WIDTH,
        "a control whose start is at or beyond the operand width",
        "the same clamp leaves nothing to extract and the result is zero, which an implementation that wrapped the start round the width would have got wrong on exactly these draws",
    ),
    (
        SEL_BEXTR_HIGH_BITS,
        "a control with non-zero bits above bit 15",
        "the architecture reads a start from bits 7:0 and a length from bits 15:8 and nothing else, so an implementation that took the whole register as a control was never shown a register that had one",
    ),
    (
        SEL_INDEX_INSIDE_WIDTH,
        "an index inside the operand width",
        "that is where the SDM zeroes the high bits and leaves CF clear, and a run that never reached it compared the clamp against one of its two answers",
    ),
    (
        SEL_INDEX_PAST_WIDTH,
        "an index at or beyond the operand width",
        "the SDM leaves the value alone and sets CF there, which is the rule remu64 had backwards while a hand-written test agreed with it",
    ),
    (
        SEL_INDEX_HIGH_BITS,
        "a source with non-zero bits above bit 7",
        "the index is bits 7:0 of that source and nothing more, so an implementation that read the whole register as the index was never shown a register that had more",
    ),
];

impl SelectorReach {
    /// A **drawn** shift or rotate count, and the classes it can land in.
    ///
    /// `reads` is the part of `reg` the instruction can see: `0xFF` for a `CL`
    /// form, the operand width for a register-count form such as `SHLX`, and
    /// narrower still where the blob masks the register before the subject
    /// instruction reads it (`and ecx,15`). What is reachable follows from it,
    /// and two classes are subtracted here with the argument at the
    /// subtraction:
    ///
    /// * **[`SEL_COUNT_MASKED`]** needs a count with a bit above the mask, so a
    ///   row whose visible bits are all inside the mask can never produce one.
    ///   The two 16-bit double-shift sequences in `shift_cond32.rs` are exactly
    ///   that: they mask ECX to 15 in the blob, because a 16-bit `SHLD` with a
    ///   masked count above 16 has an **undefined result** and comparing one
    ///   would be comparing a value the architecture does not specify.
    /// * **[`SEL_COUNT_PAST_WIDTH`]** and its partner
    ///   **[`SEL_COUNT_BELOW_WIDTH`]** need the mask to be able to reach the
    ///   operand width. The count mask is five bits below 64 and six bits at
    ///   64, so the largest count a 32-bit form can be given is 31 and the
    ///   largest a 64-bit form can be given is 63 — both one short of the
    ///   width. At those two widths the rule the pair are the two answers of is
    ///   *constantly false*: no count can reach the width, so there is no
    ///   predicate left to compare and both sides go rather than one. Demanding
    ///   the "below the width" side of a boundary whose other side cannot
    ///   happen would be demanding an input that separates nothing.
    ///
    /// A drawn count of **1** is not a class anywhere — see the type's own
    /// documentation for why the OF rule that makes it special cannot be
    /// compared by a row that draws its count.
    pub fn drawn_count(width: u64, reg: usize, reads: u64) -> Self {
        let mask: u64 = if width == 64 { 0x3F } else { 0x1F };
        let mut classes = SEL_COUNT_ZERO;
        if reads & !mask != 0 {
            classes |= SEL_COUNT_MASKED;
        }
        if reads & mask >= width {
            classes |= SEL_COUNT_BELOW_WIDTH | SEL_COUNT_PAST_WIDTH;
        }
        Self {
            kind: SelectorKind::Count,
            width,
            reg,
            reads,
            classes,
        }
    }

    /// A **drawn** `BEXTR` control, and the classes it can land in.
    ///
    /// The four regimes below are four answers to one architectural question —
    /// what the control asks for against what the operand width allows — and
    /// the fifth class is the separate rule that nothing above bit 15 of the
    /// control is read at all. Two are subtracted where the row's visible bits
    /// rule them out:
    ///
    /// * **[`SEL_BEXTR_HIGH_BITS`]** cannot arrive for a row whose blob has
    ///   already masked the control down to its two fields (`and ecx,0x3F3F`).
    /// * **[`SEL_BEXTR_START_PAST_WIDTH`]** cannot arrive when the largest
    ///   start those bits allow is still inside the operand — which is exactly
    ///   what the independently-drawn-field rows arrange, by masking the start
    ///   to 0..=63 for a 64-bit operand and 0..=31 for a 32-bit one.
    ///
    /// Both are reached by the solo rows, whose control is the whole drawn
    /// register.
    pub fn bextr_control(width: u64, reg: usize, reads: u64) -> Self {
        let start_max = reads & 0xFF;
        let length_max = (reads >> 8) & 0xFF;
        // A length of zero is reachable whatever the visible bits are, because
        // zero is a subset of every mask.
        let mut classes = SEL_BEXTR_LENGTH_ZERO;
        if reads >> 16 != 0 {
            classes |= SEL_BEXTR_HIGH_BITS;
        }
        if start_max >= width {
            classes |= SEL_BEXTR_START_PAST_WIDTH;
        }
        if length_max > 0 {
            // A length of 1 at a start of 0 fits inside any operand, so the
            // unclamped answer needs nothing but a length field that can be
            // non-zero...
            classes |= SEL_BEXTR_UNCLAMPED;
            // ...and the clamped one needs the largest start still inside the
            // operand, plus the largest length, to run off the end.
            if start_max.min(width - 1) + length_max > width {
                classes |= SEL_BEXTR_CLAMPED;
            }
        }
        Self {
            kind: SelectorKind::BextrControl,
            width,
            reg,
            reads,
            classes,
        }
    }

    /// A **drawn** `BZHI` index, and the classes it can land in.
    ///
    /// An index inside the width is reachable for every row, because zero is a
    /// subset of every mask. The other two are subtracted where the visible
    /// bits rule them out — an index the row cannot drive to the operand width,
    /// or a source with no bits above bit 7 for the "the index is only the low
    /// byte" rule to ignore.
    pub fn bzhi_index(width: u64, reg: usize, reads: u64) -> Self {
        let mut classes = SEL_INDEX_INSIDE_WIDTH;
        if reads & 0xFF >= width {
            classes |= SEL_INDEX_PAST_WIDTH;
        }
        if reads >> 8 != 0 {
            classes |= SEL_INDEX_HIGH_BITS;
        }
        Self {
            kind: SelectorKind::BzhiIndex,
            width,
            reg,
            reads,
            classes,
        }
    }

    /// Which classes this draw's selecting operand landed in.
    ///
    /// The `BEXTR` arm is an `else if` chain rather than four independent tests
    /// because its four regimes are four *answers* of one architectural
    /// question — what the control asks for, and what the operand width lets it
    /// have — and a draw gives exactly one of them. The length-zero rule wins
    /// over the start rules for the same reason the SDM states it first: with
    /// no length there is nothing for a start to be past. The high-bits class
    /// is independent of all four, because it is a different rule about the
    /// same register.
    fn classify(&self, gpr: &[u64; 16]) -> u32 {
        let value = gpr[self.reg] & self.reads;
        let mut out = 0;
        match self.kind {
            SelectorKind::Count => {
                let mask = if self.width == 64 { 0x3F } else { 0x1F };
                let masked = value & mask;
                if masked == 0 {
                    out |= SEL_COUNT_ZERO;
                }
                if value != masked {
                    out |= SEL_COUNT_MASKED;
                }
                if masked >= self.width {
                    out |= SEL_COUNT_PAST_WIDTH;
                } else if masked != 0 {
                    out |= SEL_COUNT_BELOW_WIDTH;
                }
            }
            SelectorKind::BextrControl => {
                let start = value & 0xFF;
                let length = (value >> 8) & 0xFF;
                if value >> 16 != 0 {
                    out |= SEL_BEXTR_HIGH_BITS;
                }
                if length == 0 {
                    out |= SEL_BEXTR_LENGTH_ZERO;
                } else if start >= self.width {
                    out |= SEL_BEXTR_START_PAST_WIDTH;
                } else if start + length > self.width {
                    out |= SEL_BEXTR_CLAMPED;
                } else {
                    out |= SEL_BEXTR_UNCLAMPED;
                }
            }
            SelectorKind::BzhiIndex => {
                let index = value & 0xFF;
                if value >> 8 != 0 {
                    out |= SEL_INDEX_HIGH_BITS;
                }
                if index >= self.width {
                    out |= SEL_INDEX_PAST_WIDTH;
                } else {
                    out |= SEL_INDEX_INSIDE_WIDTH;
                }
            }
        }
        out
    }
}

/// Which of [`SelectorReach`]'s input classes a case's draws actually reached.
///
/// One accumulator, because the classes are a bitmask already: `seen` is one OR
/// per draw and the report is the claim with `seen` subtracted from it. Read
/// off the **input**, not off either engine's answer — the same shape as
/// [`BcdTally`], and for the same reason: the condition is a condition on the
/// input by definition, so there is nothing downstream of it to observe.
struct SelectorTally {
    name: String,
    reach: SelectorReach,
    draws: usize,
    seen: u32,
}

impl SelectorTally {
    fn observe(&mut self, input: &X86State) {
        self.draws += 1;
        self.seen |= self.reach.classify(&input.gpr);
    }

    fn unmet(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (bit, what, why) in SELECTOR_CLASSES {
            if self.reach.classes & bit == 0 || self.seen & bit != 0 {
                continue;
            }
            out.push(format!(
                "  {}: no draw handed it {what} in {} draw(s), and {why}",
                self.name, self.draws
            ));
        }
        out
    }
}

/// Which side of each of a BCD adjust's own conditions its draws landed on.
///
/// Unlike every other tally in this file this one reads the *input*, not the
/// hardware's answer. The conditions are conditions on the input by definition —
/// `(AL AND 0FH) > 9`, `AF = 1`, `old_AL > 99H` — so there is nothing to
/// observe downstream of them, and reading the input is the whole check.
struct BcdTally {
    name: String,
    reach: BcdReach,
    /// A draw with `(AL AND 0FH) <= 9`: the branch where the adjust does not run.
    low_nibble_valid: bool,
    /// And one with `(AL AND 0FH) > 9`: the branch where it does.
    low_nibble_invalid: bool,
    af_clear: bool,
    af_set: bool,
    /// A draw with `old_AL <= 99H`, and one above it — the second condition,
    /// which only DAA and DAS read.
    al_at_most_99: bool,
    al_above_99: bool,
}

/// Which side of a decode-divergence case's one condition its draws landed on.
///
/// Like [`BcdTally`] and unlike every other tally here, this reads the *input*:
/// the conditions are conditions on the input by definition, so there is
/// nothing downstream of them to observe.
struct Mode32Tally {
    name: String,
    reach: Mode32Reach,
    /// The condition held on some draw, and did not hold on some draw. For
    /// [`Mode32Reach::Data`] neither is used; `values` carries the answer.
    held: bool,
    failed: bool,
    /// Distinct values seen, and what "value" means depends on the reach.
    ///
    /// For [`Mode32Reach::Data`] it is the word at the absolute address, and
    /// two distinct ones are all that check needs. For
    /// [`Mode32Reach::Counter`] it is the drawn counter masked by
    /// [`COUNTER_SHAPE`], and **all four** are needed — the shapes are what
    /// separate a 16-bit counter from a 32-bit one, and a run that saw only
    /// some of them compared the widths on values where they agree.
    values: HashSet<u32>,
}

impl Mode32Tally {
    /// Read the dword an absolute-`disp32` case names out of the shared scratch
    /// window. `offset` is a data-page offset, and the window starts at
    /// [`STACK_LO`].
    fn dword_at(stack: &[u8], offset: usize) -> u32 {
        let at = offset - STACK_LO;
        u32::from_le_bytes(stack[at..at + 4].try_into().expect("four bytes"))
    }

    fn observe(&mut self, input: &X86State, stack: &[u8]) {
        let condition = match self.reach {
            Mode32Reach::ArplReg { dest, src } => input.gpr[dest] & 3 < input.gpr[src] & 3,
            Mode32Reach::ArplMem { offset, src } => {
                u64::from(Self::dword_at(stack, offset)) & 3 < input.gpr[src] & 3
            }
            Mode32Reach::Wrap { reg, up, .. } => {
                let value = input.gpr[reg] as u32;
                if up { value == u32::MAX } else { value == 0 }
            }
            Mode32Reach::Carry => input.rflags & CF != 0,
            Mode32Reach::Data { offset } => {
                if self.values.len() < 2 {
                    self.values.insert(Self::dword_at(stack, offset));
                }
                return;
            }
            Mode32Reach::Counter { reg, .. } => {
                self.values.insert(input.gpr[reg] as u32 & COUNTER_SHAPE);
                // `held`/`failed` carry the second condition here rather than
                // the only one: whether the draw made the sequence's `cmp`
                // set ZF, which is what LOOPE and LOOPNE fold in.
                let equal =
                    input.gpr[state::RAX_INDEX] as u32 == input.gpr[state::RBX_INDEX] as u32;
                self.held |= equal;
                self.failed |= !equal;
                return;
            }
            Mode32Reach::Condition { cc, left, right } => {
                cmp32_condition(cc, input.gpr[left] as u32, input.gpr[right] as u32)
            }
            Mode32Reach::Address16 { regs, disp } => {
                let sum = regs
                    .iter()
                    .flatten()
                    .map(|&r| i64::from(input.gpr[r] as u16))
                    .sum::<i64>()
                    + i64::from(disp);
                !(0..=0xFFFF).contains(&sum)
            }
        };
        self.held |= condition;
        self.failed |= !condition;
    }

    /// What this case failed to reach, if anything.
    fn unmet(&self) -> Option<String> {
        let complaint = match self.reach {
            Mode32Reach::ArplReg { .. } | Mode32Reach::ArplMem { .. } => {
                match (self.held, self.failed) {
                    (false, _) => Some(
                        "no draw had the destination's RPL below the source's, so the \
                     adjustment itself never ran and an ARPL that only ever \
                     cleared ZF would have passed"
                            .to_string(),
                    ),
                    (_, false) => Some(
                        "every draw had the destination's RPL below the source's, so \
                     nothing distinguished this from an unconditional write-back"
                            .to_string(),
                    ),
                    _ => None,
                }
            }
            Mode32Reach::Wrap { up, pinned, .. } => {
                let (event, equivalent) = if up {
                    ("carry", "add reg, 1")
                } else {
                    ("borrow", "sub reg, 1")
                };
                match (self.held, pinned) {
                    (false, false) => Some(format!(
                        "no draw made the destination {event} out of 32 bits, so \
                         nothing separated this from `{equivalent}`, which writes \
                         a CF the SDM says INC and DEC leave alone"
                    )),
                    (true, true) => Some(format!(
                        "declared unable to {event} out of 32 bits because the \
                         harness pins this register, but some draw did"
                    )),
                    _ => None,
                }
            }
            Mode32Reach::Carry => match (self.held, self.failed) {
                (false, _) => Some("no draw arrived with CF set".to_string()),
                (_, false) => Some("no draw arrived with CF clear".to_string()),
                _ => None,
            },
            Mode32Reach::Condition { cc, .. } => match (self.held, self.failed) {
                (false, _) => Some(format!(
                    "no draw made condition {cc:#x} true, so the taken arm never \
                     ran and a branch that never branches would have passed"
                )),
                (_, false) => Some(format!(
                    "every draw made condition {cc:#x} true, so the not-taken arm \
                     never ran and an unconditional jump would have passed"
                )),
                _ => None,
            },
            Mode32Reach::Address16 { .. } => match (self.held, self.failed) {
                (false, _) => Some(
                    "no draw carried the 16-bit effective address outside 64 KiB, so nothing separated a 16-bit address computation from a 32-bit one"
                        .to_string(),
                ),
                (_, false) => Some(
                    "every draw carried the 16-bit effective address outside 64 KiB, so an implementation that always subtracted 64 KiB would have passed"
                        .to_string(),
                ),
                _ => None,
            },
            Mode32Reach::Data { .. } => (self.values.len() < 2).then(|| {
                "the dword at the absolute address this case names never changed, \
                 so an implementation that computed a different address would have \
                 read the same bytes"
                    .to_string()
            }),
            Mode32Reach::Counter { reads_zf, .. } => {
                // Derived from the mask rather than written as `4`, so the
                // shape and the count it implies cannot drift apart: one bit
                // set in `COUNTER_SHAPE` is two values, two bits is four.
                let wanted = 1usize << COUNTER_SHAPE.count_ones();
                if self.values.len() < wanted {
                    Some(format!(
                        "the shaped counter took only {} of its four values \
                         ({:#x?}), so some input on which a 16-bit counter and a \
                         32-bit one disagree was never drawn",
                        self.values.len(),
                        self.values
                    ))
                } else if reads_zf && !self.held {
                    Some(
                        "no draw arrived with EAX equal to EBX, so the sequence's \
                         `cmp` never set ZF and the flag half of this condition \
                         went untested"
                            .to_string(),
                    )
                } else if reads_zf && !self.failed {
                    Some(
                        "every draw arrived with EAX equal to EBX, so ZF was set \
                         throughout and nothing distinguished this from a repeat \
                         that ignores the flag"
                            .to_string(),
                    )
                } else {
                    None
                }
            }
        };
        complaint.map(|what| format!("  {}: {what}", self.name))
    }
}

impl BcdTally {
    fn observe(&mut self, input: &X86State) {
        let al = (input.gpr[state::RAX_INDEX] & 0xFF) as u8;
        self.low_nibble_valid |= al & 0x0F <= 9;
        self.low_nibble_invalid |= al & 0x0F > 9;
        self.af_clear |= input.rflags & AF == 0;
        self.af_set |= input.rflags & AF != 0;
        self.al_at_most_99 |= al <= 0x99;
        self.al_above_99 |= al > 0x99;
    }
}

impl FloatTally {
    /// Fold one draw's source operands in. XMM0 and XMM1 are the pair every
    /// packed case names.
    fn observe(&mut self, input: &X86State) {
        let mut finite = true;
        for src in [input.xmm[0], input.xmm[1]] {
            for lane in 0..128 / self.lanes {
                let v = lane_of(src, self.lanes, lane);
                let (nan, inf, den) = (
                    lane_is_nan(v, self.lanes),
                    lane_is_inf(v, self.lanes),
                    lane_is_denormal(v, self.lanes),
                );
                self.nan |= nan;
                self.infinity |= inf;
                self.denormal |= den;
                finite &= !nan && !inf;
            }
        }
        self.all_finite |= finite;
    }
}

/// Are all `128 / lanes` lanes of `v` different from one another?
///
/// Compared as bit patterns, which is what the pairing question is about: two
/// NaNs with different payloads are different lanes here, and correctly so,
/// because the instructions this gates propagate the payload.
fn lanes_all_distinct(v: u128, lanes: u32) -> bool {
    let values: Vec<u64> = (0..128 / lanes).map(|i| lane_of(v, lanes, i)).collect();
    values
        .iter()
        .enumerate()
        .all(|(i, x)| values[i + 1..].iter().all(|y| x != y))
}

/// Did any lane of `a` op `b` carry or borrow out of its lane?
fn crosses_lane(cross: LaneCross, lanes: u32, a: u128, b: u128) -> bool {
    (0..128 / lanes).any(|lane| {
        let (x, y) = (lane_of(a, lanes, lane), lane_of(b, lanes, lane));
        match cross {
            LaneCross::None => false,
            LaneCross::Add => x.checked_add(y).is_none_or(|s| s >> (lanes - 1) >> 1 != 0),
            LaneCross::Sub => x < y,
        }
    })
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

/// Each range names only immutable programs built into the hardware worker.
/// The returned instruction bytes must also match the original case on every draw.
#[derive(Clone, Copy, Debug)]
enum FixedGroup {
    X87,
    Loop,
    Jcxz,
    Movbe,
    IncDec32,
    IncDec16,
    Group1,
    Bcd,
    Jcc,
    Cmovcc,
    Setcc,
    Salc,
    Shifts,
    Rotates,
    DoubleShifts,
    WordDoubleDefined,
    X87Memory,
    X87Integer,
    X87Compare,
    X87Classify,
    X87CompareState,
    X87CompareEmpty,
    X87ConditionalMove,
    X87Unary,
    X87Convert,
    X87Transfer,
    X87Control,
    X87Env,
    X87Save,
    X87Stack,
    X87Math,
    X87Bcd,
    StackSlots,
    StackFrame,
    StackAll,
    StackNested,
    Bmi,
    Lea16,
    StackMemory,
    ArplWord,
    Arpl,
    Absolute,
    Moffs,
    Mxcsr,
    StringOnce,
    StringRep,
    StringRepe,
    StringRepne,
    FinalScalar,
    SegmentPush,
    VexVector,
    VexDecode,
    VexZero,
    PopFlags,
    NearTransfer,
    LegacySave,
    ExtendedSave,
    MaskCompare,
    ArchitecturalFault,
    WordAccumulatorLogic,
    CacheFlush,
}

fn run_fixed_group(group: FixedGroup, cases: Vec<Case>) {
    run_fixed_group_with(group, |_| cases);
}

/// Cases that embed an absolute operand must assemble it after selecting the
/// backend. On the fallback path this is still the actual legacy data page.
fn run_fixed_group_with(group: FixedGroup, build: impl FnOnce(&mut Harness) -> Vec<Case>) {
    #[cfg(target_env = "msvc")]
    let worker = fixed_whp::WhpWorker::try_build(match group {
        FixedGroup::VexVector => fixed_whp::Profile::Avx2,
        FixedGroup::MaskCompare => fixed_whp::Profile::EvexMask,
        FixedGroup::ArchitecturalFault => fixed_whp::Profile::Faults,
        FixedGroup::VexDecode | FixedGroup::VexZero | FixedGroup::ExtendedSave => {
            fixed_whp::Profile::Avx
        }
        _ => fixed_whp::Profile::Scalar,
    });
    #[cfg(target_env = "msvc")]
    let legacy = worker.is_none();
    #[cfg(not(target_env = "msvc"))]
    let legacy = true;
    if legacy && !mode32::host_supports_mode32() {
        return;
    }
    let forms = match group {
        FixedGroup::X87 => 0..19u32,
        FixedGroup::Loop => 19..25,
        FixedGroup::Jcxz => 25..27,
        FixedGroup::Movbe => 27..31,
        FixedGroup::IncDec32 => 31..47,
        FixedGroup::IncDec16 => 47..63,
        FixedGroup::Group1 => 63..71,
        FixedGroup::Bcd => 71..79,
        FixedGroup::Jcc => 79..111,
        FixedGroup::Cmovcc => 111..143,
        FixedGroup::Setcc => 143..159,
        FixedGroup::Salc => 159..160,
        FixedGroup::Shifts => 160..196,
        FixedGroup::Rotates => 196..232,
        FixedGroup::DoubleShifts => 232..242,
        FixedGroup::WordDoubleDefined => 242..246,
        FixedGroup::X87Memory => 246..258,
        FixedGroup::X87Integer => 258..270,
        FixedGroup::X87Compare => 270..287,
        FixedGroup::X87Classify => 287..294,
        FixedGroup::X87CompareState => 294..298,
        FixedGroup::X87CompareEmpty => 298..306,
        FixedGroup::X87ConditionalMove => 306..314,
        FixedGroup::X87Unary => 314..325,
        FixedGroup::X87Convert => 325..335,
        FixedGroup::X87Transfer => 335..346,
        FixedGroup::X87Control => 346..350,
        FixedGroup::X87Env => 350..352,
        FixedGroup::X87Save => 352..354,
        FixedGroup::X87Stack => 354..368,
        FixedGroup::X87Math => 368..378,
        FixedGroup::X87Bcd => 378..379,
        FixedGroup::StackSlots => 379..402,
        FixedGroup::StackFrame => 402..405,
        FixedGroup::StackAll => 405..409,
        FixedGroup::StackNested => 409..415,
        FixedGroup::Bmi => 415..428,
        FixedGroup::Lea16 => 428..440,
        FixedGroup::StackMemory => 440..442,
        FixedGroup::ArplWord => 442..443,
        FixedGroup::Arpl => 443..446,
        FixedGroup::Absolute => 446..450,
        FixedGroup::Moffs => 450..456,
        FixedGroup::Mxcsr => 456..457,
        FixedGroup::StringOnce => 457..472,
        FixedGroup::StringRep => 472..481,
        FixedGroup::StringRepe => 481..487,
        FixedGroup::StringRepne => 487..493,
        FixedGroup::FinalScalar => 493..548,
        FixedGroup::SegmentPush => 548..560,
        FixedGroup::VexVector => 560..599,
        FixedGroup::VexDecode => 599..601,
        FixedGroup::VexZero => 601..603,
        FixedGroup::PopFlags => 606..609,
        FixedGroup::NearTransfer => 609..613,
        FixedGroup::LegacySave => 613..614,
        FixedGroup::ExtendedSave => 614..616,
        FixedGroup::MaskCompare => 616..618,
        FixedGroup::ArchitecturalFault => 618..621,
        FixedGroup::WordAccumulatorLogic => 621..622,
        FixedGroup::CacheFlush => 622..624,
    };
    let count = forms.len();
    let mut h = Harness::new();
    #[cfg(target_env = "msvc")]
    {
        h.fixed_whp = worker.map(|worker| (worker, forms));
    }
    let cases = build(&mut h);
    #[cfg(target_env = "msvc")]
    let extra: usize = cases.iter().map(|case| case.cl_cf_tail.len()).sum();
    assert_eq!(cases.len(), count, "{group:?} roster");
    h.run_all(cases);
    #[cfg(target_env = "msvc")]
    if let Some((mut worker, remaining)) = h.fixed_whp.take() {
        assert!(remaining.is_empty(), "unused {group:?} fixture");
        let rows = h
            .iters
            .checked_mul(count)
            .unwrap()
            .checked_add(extra)
            .unwrap();
        worker.finish(rows);
        assert_eq!(h.comparisons, rows);
        eprintln!("WHP Mode32 {group:?}: {count} original forms; {rows} completed comparisons");
    }
    h.finish();
}

impl Harness {
    pub fn new() -> Self {
        Self {
            oracle: NativeOracle::new(),
            mode32: None,
            #[cfg(target_env = "msvc")]
            fixed_whp: None,
            #[cfg(target_env = "msvc")]
            fixed_addr16: None,
            #[cfg(target_env = "msvc")]
            fixed_branch: None,
            seed: env_num("REMU64_DIFF_SEED", DEFAULT_SEED),
            iters: env_num("REMU64_DIFF_ITERS", DEFAULT_ITERS as u64) as usize,
            failures: Vec::new(),
            comparisons: 0,
            branch_sides: Vec::new(),
            packed_reach: Vec::new(),
            string_reach: Vec::new(),
            float_reach: Vec::new(),
            bcd_reach: Vec::new(),
            mode32_reach: Vec::new(),
            predicate_reach: Vec::new(),
            fma_reach: Vec::new(),
            mask_reach: Vec::new(),
            fault_reach: Vec::new(),
            int_reach: Vec::new(),
            selector_reach: Vec::new(),
        }
    }

    /// The base of the data page the 64-bit oracle and remu64 share, for the
    /// one kind of 64-bit case that has to know it before its bytes exist: a
    /// `moffs` operand carries a **full 64-bit absolute address** and no ModRM
    /// at all, so the address is part of the encoding and has to be one both
    /// engines map.
    ///
    /// Its 32-bit counterpart is [`Harness::mode32_data_base`], which
    /// `decode.rs` uses for the absolute-`disp32` cases. This one needs no
    /// host-capability precondition, because `NativeOracle` is built in
    /// [`Harness::new`] and its page is placed by the same low-address search.
    pub fn data_base(&self) -> u64 {
        self.oracle.data_base()
    }

    /// The base of the data page the **Mode32** oracle and remu64 share, for
    /// the one kind of 32-bit case that has to know it before its bytes exist:
    /// an absolute `disp32` operand names an address, and the address has to be
    /// one both engines map. `decode.rs`'s absolute-`disp32` cases use it.
    ///
    /// Building the Mode32 oracle is what produces the answer, so this builds
    /// it — which means **the caller must have established
    /// `mode32::host_supports_mode32` first**, exactly as
    /// [`Harness::run_mode32_case`] requires. Its 64-bit counterpart,
    /// [`Harness::data_base`], has no such precondition; the two doc comments
    /// were one block until the review noticed that `data_base` was carrying
    /// this paragraph and contradicting it in the next.
    pub fn mode32_data_base(&mut self) -> u64 {
        #[cfg(target_env = "msvc")]
        if let Some(worker) = &self.fixed_addr16 {
            return worker.base();
        }
        #[cfg(target_env = "msvc")]
        if self.fixed_whp.is_some() {
            return fixed_whp::DATA_BASE;
        }
        self.mode32
            .get_or_insert_with(Mode32Oracle::new)
            .data_base()
    }

    pub fn run_all(&mut self, cases: Vec<Case>) {
        for case in cases {
            // Every case in this binary arrives here — `run_case` and
            // `run_mode32_case` are private and called from nowhere else — so
            // this is where the `Code` census takes its record. It decodes the
            // bytes the case is about to hand both engines, which is why it
            // cannot miss a roster a maintainer forgot to register anywhere:
            // there is no roster registry to forget. Off unless the census run
            // set its variable; it changes nothing else. An x87-image case
            // hands both engines `Case::executed`, the case's bytes between an
            // `FRSTOR` and an `FNSAVE`; the census records the case's own bytes,
            // because the wrapper is state transfer and not the subject.
            census::record_codes(&case.insn, case.mode32);
            // And the other thing every case passes through this line to have
            // asked of it: if the row declines to compare a flag, there has to
            // be a recorded sentence saying the architecture allows it. See
            // `exclusions.rs` for the three bugs that hid inside an exclusion
            // nobody had to justify.
            exclusions::note(&case);
            // And the third: if the blob writes a 128-bit vector register, the
            // architecture says something about bits 255:128 of it — zeroed for
            // a VEX/EVEX write, preserved for a legacy-SSE one — and a case
            // that is not `.wide()` compares neither. See `upper_half.rs`.
            upper_half::note(&case);
            if case.mode32 {
                self.run_mode32_case(&case);
            } else {
                self.run_case(&case);
            }
        }
    }

    /// The 32-bit-mode path. Deliberately its own loop rather than a branch
    /// inside [`Harness::run_case`]: of that function's five generated shapes —
    /// branch sequences, packed lanes, string buffers, planted x87 memory
    /// operands, 256-bit halves — only the string buffers can be reached from a
    /// Mode32 case, and threading a mode flag through all five would put four
    /// unreachable arms in the middle of the loop that does the comparing. What
    /// *is* shared is the part that matters: the same generator, the same seed
    /// derivation, the same `strings::prepare`, the same `compare`, the same
    /// failure list.
    ///
    /// **Except for the fixed PE32 privilege rows, the caller must have established `mode32::host_supports_mode32`
    /// first** — the excursion's far jump faults on a host that offers no
    /// 32-bit code segment, and a fault inside the stub takes the process down
    /// rather than failing a test.
    fn run_mode32_case(&mut self, case: &Case) {
        assert!(
            !case.x87_image,
            "{}: the x87 image is a 64-bit wrapper; a Mode32 case has no use for it",
            case.name
        );
        // Every Mode32 case in this binary arrives here and nowhere else,
        // which is what makes the coverage number in `census.rs` a count of
        // what runs rather than of what a grep finds. Off unless the census
        // run set its variable; it changes nothing else.
        census::record(&case.name);
        // CLI/STI and INTO use per-case PE32 subjects. The addr16 string roster
        // owns one PE32 worker shared across its cases. All data generation, guest execution and accounting
        // below remain shared with the rest of the original Mode32 suite.
        #[cfg(target_env = "msvc")]
        let mut fixed = match (case.faults, case.fault_byte, case.insn.as_slice()) {
            (true, None, [0xfa | 0xfb]) => Some(veh::FixedWorker::build()),
            (true, None, [0xce]) => Some(veh::FixedWorker::scalar32()),
            _ => None,
        };
        #[cfg(target_env = "msvc")]
        let whp_form = self
            .fixed_whp
            .as_mut()
            .map(|(_, forms)| forms.next().expect("more cases than fixed WHP fixtures"));
        #[cfg(target_env = "msvc")]
        let fixed_page = fixed
            .as_ref()
            .map(|w| w.base() + STACK_HI as u64)
            .or(whp_form.map(|_| fixed_whp::DATA_BASE))
            .or_else(|| {
                self.fixed_addr16
                    .as_ref()
                    .or(self.fixed_branch.as_ref())
                    .map(|w| w.base())
            });
        #[cfg(not(target_env = "msvc"))]
        let fixed_page: Option<u64> = None;
        #[cfg(target_env = "msvc")]
        let entry_selectors = whp_form
            .map(|_| fixed_whp::SELECTORS)
            .unwrap_or_else(remu::compat_selectors);
        #[cfg(not(target_env = "msvc"))]
        let entry_selectors = remu::compat_selectors();
        let (data_base, rsp) = if let Some(page) = fixed_page {
            (page, page + STACK_OFF as u64)
        } else {
            let oracle = self.mode32.get_or_insert_with(Mode32Oracle::new);
            oracle
                .compile(&case.insn)
                .unwrap_or_else(|e| panic!("failed to JIT 32-bit stub for {}: {e}", case.name));
            (oracle.data_base(), oracle.stack_pointer())
        };

        let mut rng = Rng::new(seed_for(self.seed, &case.name));
        let mut reported = false;
        let mut first_native_fault = true;
        let mut bcd = case.bcd.map(|reach| BcdTally {
            name: case.name.clone(),
            reach,
            low_nibble_valid: false,
            low_nibble_invalid: false,
            af_clear: false,
            af_set: false,
            al_at_most_99: false,
            al_above_99: false,
        });
        let mut reach = case.reach.map(|reach| Mode32Tally {
            name: case.name.clone(),
            reach,
            held: false,
            failed: false,
            values: HashSet::new(),
        });
        let mut strings = case.string.map(|plan| StringTally {
            name: case.name.clone(),
            plan,
            zero_count: false,
            long_count: false,
            forward: false,
            backward: false,
            early_exit: false,
            ran_to_end: false,
            touched: false,
        });
        // The same requirement `run_case` puts on an integer roster, built here
        // as well as there so a Mode32 roster cannot quietly be the one with no
        // coverage requirement behind it. See [`IntReach`].
        let mut integers = case.integer.map(|reach| IntTally {
            name: case.name.clone(),
            reach,
            defined: case.flags,
            draws: 0,
            seen_set: 0,
            seen_clear: 0,
            cf_in_set: false,
            cf_in_clear: false,
        });
        // And the same requirement for a drawn shift count or BMI control,
        // built in this loop as well as in `run_case` for the same reason: the
        // `CODE32` shift roster is the larger of the two, and a Mode32 case
        // that quietly carried no coverage requirement is the defect
        // `Case::cl_max` refuses loudly. See [`SelectorReach`].
        let mut selectors = case.selector.map(|reach| SelectorTally {
            name: case.name.clone(),
            reach,
            draws: 0,
            seen: 0,
        });
        let mut masked = case.masked.map(|plan| MaskTally {
            name: case.name.clone(),
            elems: plan.elems,
            all_enabled: false,
            all_disabled: false,
            mixed: false,
        });
        // The same requirement `run_case` puts on a float roster, and here for
        // the same reason: an x87 case whose draws never carried a NaN, an
        // infinity or a denormal compared the two engines only on the values
        // where every plausible implementation agrees. Built here as well as
        // there because a Mode32 x87 roster that quietly had *no* coverage
        // requirement is exactly the shape `Case::cl_max` refuses loudly. See
        // `x87_mode32.rs`.
        let mut floats = case.ieee_inputs.then(|| FloatTally {
            name: case.name.clone(),
            lanes: case.lanes,
            nan: false,
            infinity: false,
            denormal: false,
            all_finite: false,
        });
        let mut faulting = case.faults.then(|| FaultTally {
            name: case.name.clone(),
            draws: 0,
            host_faulted: 0,
            remu_refused: 0,
            host_faults: std::collections::BTreeMap::new(),
        });

        // Allocated once and refilled per iteration rather than allocated per
        // iteration. The *contents* must be fresh every draw — that is what
        // makes a stray write into the scratch page show up as a difference
        // instead of landing on a value that was already there — but the
        // allocation never had to be. At 100,000 draws over three hundred-odd
        // cases the old form was ~35 million allocations of 3 KiB per full run,
        // and roughly 100 GiB of write traffic, for a buffer whose length never
        // changes.
        let mut stack = vec![0u8; STACK_HI - STACK_LO];

        let inputs =
            std::iter::repeat_n(None, self.iters).chain(case.cl_cf_tail.iter().copied().map(Some));
        for (iter, boundary) in inputs.enumerate() {
            // Narrowed once, here, and then handed to both engines — so the
            // thing remu64 is given is byte for byte the thing the hardware was
            // given, which is the property the whole comparison rests on.
            let mut input = narrow_to_mode32(&gen_state(
                &mut rng, rsp, case.lanes, case.kind, /* wide */ false,
            ));
            apply_pins(case, &mut input);
            if let Some((cl, cf)) = boundary {
                input.gpr[state::RCX_INDEX] = (input.gpr[state::RCX_INDEX] & !0xff) | u64::from(cl);
                input.rflags = (input.rflags & !CF) | if cf { CF } else { 0 };
            }
            // The three post-draw constraints a vector case can ask for, applied
            // *after* the narrowing so that what each one writes is inside the
            // subset a 32-bit excursion can carry — and applied here as well as
            // in `run_case` because a builder that silently did nothing in this
            // mode is the defect `Case::cl_max` refuses loudly. See
            // `Case::bounded_float_lanes`, `Case::implicit_pointer` and
            // `MaskPlan`; `Case::masked` is what checks that a Mode32 plan stays
            // inside the low 128 bits the excursion transfers.
            if case.bounded_lanes {
                bound_float_lanes(case.lanes, /* wide */ false, &mut input);
            }
            if let Some((reg, offset)) = case.implicit_pointer {
                input.gpr[reg] = rsp.wrapping_add_signed(offset as i64) & u64::from(u32::MAX);
            }
            if let Some(plan) = &case.masked {
                let enabled = shape_masked(plan, &mut rng, &mut input);
                if let Some(t) = &mut masked {
                    t.observe(enabled);
                }
            }
            // And the fourth: a divide whose operands are shaped so that `#DE`
            // cannot happen. Applied here as well as in `run_case` because the
            // divide rows are a gap at both bitnesses; see [`DivPlan`].
            if let Some(plan) = &case.divide {
                constrain_division(plan, &mut input);
            }
            if let Some(t) = &mut bcd {
                t.observe(&input);
            }

            for chunk in stack.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes()[..chunk.len()]);
            }
            // The one post-draw constraint that shapes *memory* rather than a
            // register. Applied in both modes for the reason `Case::divides` is:
            // a builder that silently did nothing in one of them is the defect
            // `Case::cl_max` refuses loudly. See [`Case::zeroing`].
            for &(offset, width) in &case.zeroed {
                let at = (STACK_OFF as i32 + offset) as usize - STACK_LO;
                stack[at..at + width].fill(0);
            }

            // An x87 case reads its operands from the scratch page, so the
            // generated pair is planted there — the same block `run_case` runs,
            // over the same slots, because the excursion's ESP is the 64-bit
            // stub's RSP truncated and `X87_SRC_A`/`X87_SRC_B` are offsets from
            // it. Without this the sequences in `x87_mode32.rs` would load the
            // harness's stack *noise* instead of a drawn IEEE-754 value: both
            // engines would still be handed the same bytes, so the cases would
            // pass, and they would have compared x87 arithmetic on uniformly
            // random bit patterns that are almost never anything but a NaN.
            if case.memory_operands {
                for (slot, value) in [(X87_SRC_A, input.xmm[0]), (X87_SRC_B, input.xmm[1])] {
                    let at = (STACK_OFF as i32 + slot) as usize - STACK_LO;
                    stack[at..at + 16].copy_from_slice(&value.to_le_bytes());
                }
            }
            if let Some(t) = &mut floats {
                t.observe(&input);
            }

            // A string case's pointers, count and buffer contents are part of
            // its input, exactly as at address size 64 — and the same
            // `prepare`, because nothing about aiming a pointer into the shared
            // page changes with the mode. What does change is that it must not
            // put noise in the upper half of ECX/ESI/EDI: there is no upper
            // half here, and `assert_mode32_expressible` refuses a state that
            // claims one. `StringPlan::mode32` is what tells it so.
            if let Some(plan) = &case.string {
                strings::prepare(
                    plan,
                    &mut rng,
                    data_base,
                    STACK_LO as u64,
                    &mut input,
                    &mut stack,
                );
            }
            if let Some(t) = &mut reach {
                t.observe(&input, &stack);
            }

            #[cfg(target_env = "msvc")]
            if let Some(form) = whp_form.filter(|&f| fixed_whp::is_fault_form(f)) {
                let t = faulting
                    .as_mut()
                    .expect("architectural fault must be declared");
                let (native, window) = self
                    .fixed_whp
                    .as_mut()
                    .unwrap()
                    .0
                    .observe_fault(form, &case.insn, &input, &stack);
                // The worker and transport have checked the actual vector and error
                // code on every draw; do not invent a Win32 exception record for it.
                t.draws += 1;
                t.host_faulted += 1;
                remu::compare_fixed_exception(
                    &case.insn, &input, data_base, &stack, &native, &window,
                );
                t.remu_refused += 1;
                self.comparisons += 1;
                continue;
            }
            #[cfg(target_env = "msvc")]
            let privilege_fault = fixed.as_mut().map(|w| {
                if case.insn == [0xce] {
                    w.scalar(&case.insn, [0, 1, 6, 7].map(|i| input.gpr[i]), input.rflags)
                        .0
                        .expect("original INTO input must trap")
                } else {
                    w.privilege(case.insn[0], &input, &stack)
                }
            });
            #[cfg(not(target_env = "msvc"))]
            let privilege_fault: Option<veh::HostFault> = None;
            #[cfg(target_env = "msvc")]
            let string_fault = self
                .fixed_addr16
                .as_mut()
                .map(|w| w.addr16_fault(&case.insn, &input, &stack));
            #[cfg(not(target_env = "msvc"))]
            let string_fault: Option<veh::HostFault> = None;
            #[cfg(target_env = "msvc")]
            let branch = self
                .fixed_branch
                .as_mut()
                .map(|w| w.branch_fault(&case.insn, &input, data_base, &stack));
            #[cfg(not(target_env = "msvc"))]
            let branch: Option<(veh::HostFault, remu64::EmulatorError)> = None;
            #[cfg(target_env = "msvc")]
            let whp_result = whp_form.map(|form| {
                self.fixed_whp
                    .as_mut()
                    .unwrap()
                    .0
                    .observe(form, &case.insn, &input, &stack)
            });
            #[cfg(not(target_env = "msvc"))]
            let whp_result = None;
            let (native_result, host_fault) = if let Some(f) = branch
                .as_ref()
                .map(|b| b.0)
                .or(privilege_fault)
                .or(string_fault)
            {
                (None, Some(f))
            } else if let Some(result) = whp_result {
                (Some(result), None)
            } else {
                let oracle = self.mode32.as_mut().expect("Mode32 native oracle");
                let result = oracle.run_with_draw(&input, &stack, Some((&case.name, iter)));
                (Some(result), oracle.last_fault())
            };
            if let Some(f) = host_fault
                && first_native_fault
            {
                first_native_fault = false;
                let _ = write_native_witness(
                    &mut std::io::stderr().lock(),
                    format_args!(
                        "mode=32 case={:?} draw={iter} seed={:#x} declared={}",
                        case.name, self.seed, case.faults
                    ),
                    &f,
                );
            }
            if case.faults || host_fault.is_some() {
                let refusal = match privilege_fault.or(string_fault) {
                    Some(f) => Some(remu::fixed_refusal(
                        &case.insn, &input, data_base, &stack, &f,
                    )),
                    None => match branch {
                        Some((_, err)) => Some(err),
                        None => remu::run_mode32(&case.insn, &input, data_base, &stack).err(),
                    },
                };
                if let Some(t) = &mut faulting {
                    t.draws += 1;
                    t.remu_refused += usize::from(refusal.is_some());
                    if let Some(f) = host_fault {
                        t.host_faulted += 1;
                        t.host_faults
                            .entry((f.code, FaultSite::from_capture(&f)))
                            .or_insert(f);
                    }
                }
                match fault_divergence(case, host_fault, refusal.as_ref()) {
                    Some(line) if !reported => {
                        reported = true;
                        self.failures.push(format!(
                            "{} ({}) at iter {iter} [seed {:#x}]
{}{line}",
                            case.name,
                            disasm(case),
                            self.seed,
                            describe_input(case, &input),
                        ));
                    }
                    Some(_) => {}
                    None => self.comparisons += 1,
                }
                continue;
            }
            let (native, native_stack) = native_result.expect("nonfaulting draw must return state");
            if let Some(t) = &mut strings {
                let count = t.plan.count_of(&input);
                let walked = count > 0;
                t.zero_count |= count == 0;
                t.long_count |= count > 1;
                t.forward |= walked && input.rflags & DF == 0;
                t.backward |= walked && input.rflags & DF != 0;
                let left = native.gpr[1] & t.plan.addr_mask();
                if walked && t.plan.repeat != Repeat::Once {
                    t.early_exit |= left != 0;
                    t.ran_to_end |= left == 0;
                }
                t.touched |= native_stack != stack;
            }
            if let Some(t) = &mut integers {
                t.observe(&input, &native);
            }
            // Read off the narrowed `input` both engines were handed, so what
            // the tally records is the selector the instruction actually saw
            // rather than the one the draw produced before narrowing.
            if let Some(t) = &mut selectors {
                t.observe(&input);
            }

            let (emulated, emulated_stack, end_rip) = match remu::run_mode32_with_selectors(
                &case.insn,
                &input,
                data_base,
                &stack,
                entry_selectors,
            ) {
                Ok(result) => result,
                Err(e) => {
                    if !reported {
                        reported = true;
                        self.failures.push(format!(
                            "{} ({}): remu64 refused to execute at iter {iter}: {e:?}\n{}",
                            case.name,
                            disasm(case),
                            describe_input(case, &input)
                        ));
                    }
                    continue;
                }
            };
            self.comparisons += 1;

            if let Some(diff) = compare(
                case,
                &input,
                &native,
                &emulated,
                &native_stack,
                &emulated_stack,
                end_rip,
            ) && !reported
            {
                reported = true;
                self.failures.push(format!(
                    "{} ({}) diverged at iter {iter} [seed {:#x}]\n{}{}",
                    case.name,
                    disasm(case),
                    self.seed,
                    describe_input(case, &input),
                    diff
                ));
            }
        }

        #[cfg(target_env = "msvc")]
        if let Some(mut worker) = fixed {
            worker.finish(self.iters);
            eprintln!("PE32 {}: {} subject faults compared", case.name, self.iters);
        }
        if let Some(t) = bcd {
            self.bcd_reach.push(t);
        }
        if let Some(t) = reach {
            self.mode32_reach.push(t);
        }
        if let Some(t) = strings {
            self.string_reach.push(t);
        }
        if let Some(t) = masked {
            self.mask_reach.push(t);
        }
        if let Some(t) = floats {
            self.float_reach.push(t);
        }
        if let Some(t) = integers {
            self.int_reach.push(t);
        }
        if let Some(t) = selectors {
            self.selector_reach.push(t);
        }
        if let Some(t) = faulting {
            self.fault_reach.push(t);
        }
    }

    fn run_case(&mut self, case: &Case) {
        let executed = case.executed();
        self.oracle
            .compile(&executed, case.wide)
            .unwrap_or_else(|e| panic!("failed to JIT stub for {}: {e}", case.name));

        let data_base = self.oracle.data_base();
        let rsp = self.oracle.stack_pointer();
        let mut rng = Rng::new(seed_for(self.seed, &case.name));
        let mut reported = false;
        let mut first_native_fault = true;
        let (mut went_taken, mut went_not_taken) = (0usize, 0usize);
        let mut packed = PackedTally {
            name: case.name.clone(),
            lanes: case.lanes,
            cross: case.cross,
            shape: case.shape,
            results: HashSet::new(),
            mixed_lanes: false,
            crossed: false,
            pairs_lanes: case.pairs_lanes,
            distinct_lanes: false,
        };
        let mut floats = case.ieee_inputs.then(|| FloatTally {
            name: case.name.clone(),
            lanes: case.lanes,
            nan: false,
            infinity: false,
            denormal: false,
            all_finite: false,
        });
        // Only long-mode addr32 repeated strings use the calibrated guest;
        // unknown host behavior cannot disable unrelated instruction tests.
        let rep_policy = if case
            .string
            .is_some_and(|p| p.addr_bits == 32 && p.repeat != Repeat::Once)
        {
            remu::rep_profile::measured()
        } else {
            Default::default()
        };
        let mut strings = case.string.map(|plan| StringTally {
            name: case.name.clone(),
            plan,
            zero_count: false,
            long_count: false,
            forward: false,
            backward: false,
            early_exit: false,
            ran_to_end: false,
            touched: false,
        });
        let mut fma = case.fma.map(|reach| FmaTally {
            name: case.name.clone(),
            lanes: case.lanes,
            reach,
            three_distinct: false,
            negative_addend: false,
            dirty_upper: false,
            alternating_lanes: false,
        });
        let mut masked = case.masked.map(|plan| MaskTally {
            name: case.name.clone(),
            elems: plan.elems,
            all_enabled: false,
            all_disabled: false,
            mixed: false,
        });
        let mut faulting = case.faults.then(|| FaultTally {
            name: case.name.clone(),
            draws: 0,
            host_faulted: 0,
            remu_refused: 0,
            host_faults: std::collections::BTreeMap::new(),
        });
        let mut integers = case.integer.map(|reach| IntTally {
            name: case.name.clone(),
            reach,
            defined: case.flags,
            draws: 0,
            seen_set: 0,
            seen_clear: 0,
            cf_in_set: false,
            cf_in_clear: false,
        });
        let mut selectors = case.selector.map(|reach| SelectorTally {
            name: case.name.clone(),
            reach,
            draws: 0,
            seen: 0,
        });

        // Allocated once, refilled per draw — see the same hoist in
        // `run_mode32_case`. The contents must be fresh every iteration; the
        // allocation never had to be.
        let mut stack = vec![0u8; STACK_HI - STACK_LO];

        for iter in 0..self.iters {
            let mut input = gen_state(&mut rng, rsp, case.lanes, case.kind, case.wide);
            apply_pins(case, &mut input);
            input.mxcsr = case.mxcsr;
            // An implicitly-addressed destination has to land inside the shared
            // scratch window in both engines. See `Case::implicit_pointer`.
            if let Some((reg, offset)) = case.implicit_pointer {
                input.gpr[reg] = rsp.wrapping_add_signed(offset as i64);
            }
            // A dot product's operands, held inside the range where its result
            // is a number the architecture actually pins. See
            // `Case::bounded_float_lanes`.
            if case.bounded_lanes {
                bound_float_lanes(case.lanes, case.wide, &mut input);
            }
            // A masked form's mask — and a gather's vector index with it — is
            // constrained after the draw and before either engine sees it, so
            // both are handed the identical shaped state. See `MaskPlan`.
            if let Some(plan) = &case.masked {
                let enabled = shape_masked(plan, &mut rng, &mut input);
                if let Some(t) = &mut masked {
                    t.observe(enabled);
                }
            }
            // A divide's operands, shaped so that `#DE` is architecturally
            // impossible. See [`DivPlan`] for what that removes and why it is a
            // constraint rather than an exemption.
            if let Some(plan) = &case.divide {
                constrain_division(plan, &mut input);
            }
            if let Some(t) = &mut floats {
                t.observe(&input);
            }
            if let Some(t) = &mut fma {
                t.observe(&input);
            }
            if let Some(max) = case.cl_limit {
                let cl = (input.gpr[1] & 0xFF) % (max + 1);
                input.gpr[1] = (input.gpr[1] & !0xFF) | cl;
            }

            // Fresh, non-uniform stack bytes each iteration so a stray write
            // into the scratch stack shows up as a difference instead of
            // landing on a value that happened to already be there. The buffer
            // is hoisted out of the loop; only its contents are per-draw.
            for chunk in stack.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes()[..chunk.len()]);
            }
            // The one post-draw constraint that shapes *memory* rather than a
            // register. Applied in both modes for the reason `Case::divides` is:
            // a builder that silently did nothing in one of them is the defect
            // `Case::cl_max` refuses loudly. See [`Case::zeroing`].
            for &(offset, width) in &case.zeroed {
                let at = (STACK_OFF as i32 + offset) as usize - STACK_LO;
                stack[at..at + width].fill(0);
            }

            // An x87 case reads its operands from the scratch page, so the
            // generated pair is planted there — as part of the same buffer both
            // engines are handed, so it is input in exactly the sense every
            // other part of the state is.
            if case.memory_operands {
                for (slot, value) in [(X87_SRC_A, input.xmm[0]), (X87_SRC_B, input.xmm[1])] {
                    let at = (STACK_OFF as i32 + slot) as usize - STACK_LO;
                    stack[at..at + 16].copy_from_slice(&value.to_le_bytes());
                }
            }
            // Drawn last, so a case without the image keeps its stream.
            let planted_x87 = case
                .x87_image
                .then(|| x87_image::plant(&mut stack, &mut rng, case.x87_pending));

            // A string case's pointers, count and buffer contents are part of
            // its input, so they are drawn here and then handed to both engines
            // exactly as every other part of the state is.
            if let Some(plan) = &case.string {
                strings::prepare(
                    plan,
                    &mut rng,
                    data_base,
                    STACK_LO as u64,
                    &mut input,
                    &mut stack,
                );
            }

            let (mut native, mut native_stack) = self.oracle.run(&input, &stack);
            if case.repeated {
                for _ in 0..8 {
                    let (again, again_stack) = self.oracle.run(&input, &stack);
                    let same = again.gpr == native.gpr && again_stack == native_stack;
                    (native, native_stack) = (again, again_stack);
                    if same {
                        break;
                    }
                }
            }

            // The fault net, before anything reads `native`. A stub that
            // faulted never reached its capture, so the output block still
            // holds the previous draw's answers and every tally and comparison
            // below it would be reading a ghost. See `veh.rs`.
            let host_fault = self.oracle.last_fault();
            if let Some(f) = host_fault
                && first_native_fault
            {
                first_native_fault = false;
                let _ = write_native_witness(
                    &mut std::io::stderr().lock(),
                    format_args!(
                        "mode=64 case={:?} draw={iter} seed={:#x} declared={}",
                        case.name, self.seed, case.faults
                    ),
                    &f,
                );
            }
            if case.faults || host_fault.is_some() {
                let refusal = remu::run_with_rep_profile(
                    &executed, &input, data_base, &stack, case.wide, rep_policy,
                )
                .err();
                if let Some(t) = &mut faulting {
                    t.draws += 1;
                    t.remu_refused += usize::from(refusal.is_some());
                    if let Some(f) = host_fault {
                        t.host_faulted += 1;
                        t.host_faults
                            .entry((f.code, FaultSite::from_capture(&f)))
                            .or_insert(f);
                    }
                }
                let divergence = fault_divergence(case, host_fault, refusal.as_ref())
                    .or_else(|| x87_left_as_found(planted_x87, host_fault, refusal.as_ref()));
                match divergence {
                    Some(line) if !reported => {
                        reported = true;
                        self.failures.push(format!(
                            "{} ({}) at iter {iter} [seed {:#x}]\n{}{line}",
                            case.name,
                            disasm(case),
                            self.seed,
                            describe_input(case, &input),
                        ));
                    }
                    Some(_) => {}
                    // Two refusals that agree is a comparison, and is counted
                    // as one: `finish` asserts the suite ran some, and a
                    // roster of faulting cases contributing nothing to that
                    // number would be a roster the harness cannot see.
                    None => self.comparisons += 1,
                }
                continue;
            }

            if let Some(t) = &mut strings {
                let count = t.plan.count_of(&input);
                let walked = count > 0;
                t.zero_count |= count == 0;
                t.long_count |= count > 1;
                t.forward |= walked && input.rflags & DF == 0;
                t.backward |= walked && input.rflags & DF != 0;
                let left = native.gpr[1] & t.plan.addr_mask();
                if walked && t.plan.repeat != Repeat::Once {
                    t.early_exit |= left != 0;
                    t.ran_to_end |= left == 0;
                }
                t.touched |= native_stack != stack;
            }
            // The flag answers this draw produced, read off the hardware. It
            // sits below the fault net for the same reason every other tally
            // does: a stub that faulted never reached its capture, so `native`
            // would be the previous draw's answers.
            if let Some(t) = &mut integers {
                t.observe(&input, &native);
            }
            // And the input class that selected which of the instruction's
            // rules applied, read off the same `input` — after `cl_limit` has
            // narrowed the drawn count, so the tally sees the count the
            // instruction was given rather than the one the draw produced.
            if let Some(t) = &mut selectors {
                t.observe(&input);
            }
            if case.branch {
                match native.gpr[WITNESS_REG] {
                    BRANCH_TAKEN => went_taken += 1,
                    BRANCH_NOT_TAKEN => went_not_taken += 1,
                    other => panic!(
                        "{}: hardware left {other:#x} in the witness register, so the \
                         sequence did not run to either of its two ends",
                        case.name
                    ),
                }
            }
            if case.packed {
                let result = native.xmm[DEST_XMM];
                if packed.results.len() < 2 {
                    packed.results.insert(result);
                }
                let lanes = case.lanes;
                let first = lane_of(result, lanes, 0);
                packed.mixed_lanes |=
                    (1..128 / lanes).any(|lane| lane_of(result, lanes, lane) != first);
                packed.crossed |= crosses_lane(case.cross, lanes, input.xmm[0], input.xmm[1]);
                packed.distinct_lanes |= case.pairs_lanes
                    && input.xmm[0] != input.xmm[1]
                    && [input.xmm[0], input.xmm[1]]
                        .iter()
                        .all(|&v| lanes_all_distinct(v, lanes));
            }
            let (emulated, emulated_stack, end_rip) = match remu::run_with_rep_profile(
                &executed, &input, data_base, &stack, case.wide, rep_policy,
            ) {
                Ok(result) => result,
                Err(e) => {
                    if !reported {
                        reported = true;
                        self.failures.push(format!(
                            "{} ({}): remu64 refused to execute at iter {iter}: {e:?}\n{}",
                            case.name,
                            disasm(case),
                            describe_input(case, &input)
                        ));
                    }
                    continue;
                }
            };
            self.comparisons += 1;

            let diff = compare(
                case,
                &input,
                &native,
                &emulated,
                &native_stack,
                &emulated_stack,
                end_rip,
            );
            // One report per instruction: the first counterexample is the one
            // worth debugging, and the rest are almost always the same bug.
            if let Some(diff) = diff
                && !reported
            {
                reported = true;
                self.failures.push(format!(
                    "{} ({}) diverged at iter {iter} [seed {:#x}]\n{}{}",
                    case.name,
                    disasm(case),
                    self.seed,
                    describe_input(case, &input),
                    diff
                ));
            }
        }

        if case.branch {
            self.branch_sides.push(BranchTally {
                name: case.name.clone(),
                taken: went_taken,
                not_taken: went_not_taken,
                constant: case.constant,
            });
        }
        if case.packed {
            self.packed_reach.push(packed);
        }
        if let Some(t) = strings {
            self.string_reach.push(t);
        }
        if let Some(t) = floats {
            self.float_reach.push(t);
        }
        if let Some(p) = case.predicate {
            self.predicate_reach.push(p);
        }
        if let Some(t) = fma {
            self.fma_reach.push(t);
        }
        if let Some(t) = masked {
            self.mask_reach.push(t);
        }
        if let Some(t) = faulting {
            self.fault_reach.push(t);
        }
        if let Some(t) = integers {
            self.int_reach.push(t);
        }
        if let Some(t) = selectors {
            self.selector_reach.push(t);
        }
    }

    pub fn finish(self) {
        if !self.failures.is_empty() {
            panic!(
                "\n{} instruction(s) diverged from the hardware over {} comparisons:\n\n{}\n",
                self.failures.len(),
                self.comparisons,
                self.failures.join("\n")
            );
        }
        assert!(self.comparisons > 0, "harness ran no comparisons");
        // Every case of this harness ran and none diverged; only the reach
        // tallies below are left, which one iteration per case cannot meet.
        // The census child says so, so its parent can tell a test that fails
        // here by design from one that crashed or diverged before its roster
        // ended (task GATEFLAKE-A fix round 1, M4). Off unless the census run
        // set its variable.
        census::record_finished();

        // The faulting cases' coverage check, and the one that would be
        // easiest to do without: a `.faulting()` case whose subject faulted on
        // *some* draws still agrees with remu64 on the rest, so the run goes
        // green while the case tests nothing on most of its iterations. The
        // requirement is every draw on both engines, and the message says
        // which side fell short — because "the host stopped faulting" and
        // "remu64 stopped refusing" are opposite findings and a single count
        // cannot tell them apart.
        let mut partial = Vec::new();
        for t in &self.fault_reach {
            if t.host_faulted != t.draws {
                partial.push(format!(
                    "  {}: the hardware faulted on {} of {} draws, so the rest \
                     compared two engines that both did nothing",
                    t.name, t.host_faulted, t.draws
                ));
            }
            if t.remu_refused != t.draws {
                partial.push(format!(
                    "  {}: remu64 refused on {} of {} draws",
                    t.name, t.remu_refused, t.draws
                ));
            }
            if t.host_faults.len() > 1 {
                partial.push(format!(
                    "  {}: the hardware refused this blob in {} different ways \
                     across its draws — {} — so at most one of them is the \
                     refusal the case is named for",
                    t.name,
                    t.host_faults.len(),
                    t.host_faults
                        .values()
                        .map(fault_evidence)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        assert!(
            partial.is_empty(),
            "\n{} faulting case(s) did not fault on every draw:\n{}\n",
            partial.len(),
            partial.join("\n")
        );

        // A branch case that only ever goes one way agrees with the hardware
        // whatever remu64 does with the condition, so it proves nothing. Some
        // pairings genuinely cannot vary — `test; jo` after TEST has cleared OF
        // — and those are declared. Checking both directions of that claim is
        // the point: an undeclared case that never varied is a case whose
        // inputs are too narrow to test it, and a declared case that *did* vary
        // means the declared reason is wrong.
        let mut wrong = Vec::new();
        for t in &self.branch_sides {
            match (t.taken == 0 || t.not_taken == 0, t.constant) {
                (true, false) => wrong.push(format!(
                    "  {}: hardware always went the same way (taken={}, not-taken={}), \
                     so the condition was never actually tested",
                    t.name, t.taken, t.not_taken
                )),
                (false, true) => wrong.push(format!(
                    "  {}: declared architecturally constant, but the hardware went \
                     both ways (taken={}, not-taken={})",
                    t.name, t.taken, t.not_taken
                )),
                _ => {}
            }
        }
        assert!(
            wrong.is_empty(),
            "\n{} branch case(s) did not test what they claim to:\n{}\n",
            wrong.len(),
            wrong.join("\n")
        );

        // The packed equivalent. A packed case runs the same instruction on both
        // engines whatever the operands are, so it passes trivially on inputs
        // that no wrong implementation would get wrong either. These three
        // checks are what make the operands' structure a claim the harness has
        // to keep rather than a comment.
        let mut thin = Vec::new();
        for t in &self.packed_reach {
            let varied = t.results.len() >= 2;
            match (t.shape, varied) {
                (LaneShape::Free | LaneShape::Uniform, false) => thin.push(format!(
                    "  {}: the hardware produced one single result for every draw, \
                     so the operands never varied the answer",
                    t.name
                )),
                (LaneShape::Pinned, true) => thin.push(format!(
                    "  {}: declared architecturally pinned, but the hardware produced \
                     more than one result",
                    t.name
                )),
                _ => {}
            }
            match (t.shape, t.mixed_lanes) {
                (LaneShape::Free, false) => thin.push(format!(
                    "  {}: no draw produced a result whose {}-bit lanes differed from \
                     each other, so an implementation that computed one lane and \
                     broadcast it would have passed",
                    t.name, t.lanes
                )),
                (LaneShape::Uniform | LaneShape::Pinned, true) => thin.push(format!(
                    "  {}: declared to have architecturally identical lanes, but the \
                     hardware produced a result whose {}-bit lanes differed",
                    t.name, t.lanes
                )),
                _ => {}
            }
            if t.pairs_lanes && !t.distinct_lanes {
                thin.push(format!(
                    "  {}: no draw had pairwise-distinct {}-bit lanes in both operands \
                     with the two operands differing, so an implementation that paired \
                     the wrong neighbours — or wrote the destination's pairs into \
                     the wrong half — would have produced the same answer",
                    t.name, t.lanes
                ));
            }
            if t.cross != LaneCross::None && !t.crossed {
                let event = match t.cross {
                    LaneCross::Add => "carry out of",
                    LaneCross::Sub => "borrow out of",
                    LaneCross::None => unreachable!(),
                };
                thin.push(format!(
                    "  {}: no draw made any lane {} its {}-bit width, so a carry \
                     bleeding into the neighbouring lane would not have shown up",
                    t.name, event, t.lanes
                ));
            }
        }
        assert!(
            thin.is_empty(),
            "\n{} packed case(s) ran on inputs too weak to test them:\n{}\n",
            thin.len(),
            thin.join("\n")
        );

        // And the string equivalent. What has to be reached here is not a set of
        // values but a set of *termination behaviours*: the empty count, a count
        // long enough for a per-iteration mistake to show, both directions, and
        // for the conditional forms both an early exit and a run to the end.
        // Each of the last two is what makes the other mean something — a REPNE
        // that always stops at the first element never tests the count, and one
        // that never stops early is indistinguishable from an unconditional REP.
        let mut untested = Vec::new();
        for t in &self.string_reach {
            let mut want = |ok: bool, what: &str| {
                if !ok {
                    untested.push(format!("  {}: {what}", t.name));
                }
            };
            if t.plan.repeat != Repeat::Once {
                want(
                    t.zero_count,
                    "no draw had a count of zero, so the rule that an empty repeat \
                     does nothing was never exercised",
                );
                want(
                    t.long_count,
                    "no draw had a count above one, so nothing distinguished this \
                     from a single un-repeated operation",
                );
                want(
                    t.ran_to_end,
                    "no draw ran its count out, so the count never actually \
                     terminated the loop",
                );
            }
            want(
                t.forward,
                "no draw ran with DF clear, so the increment direction was untested",
            );
            want(
                t.backward,
                "no draw ran with DF set, so the decrement direction was untested",
            );

            match (t.plan.repeat.conditional(), t.early_exit) {
                (true, false) => want(
                    false,
                    "no draw stopped before the count ran out, so the early-exit \
                     condition was never tested and an unconditional repeat would \
                     have passed",
                ),
                (false, true) => want(
                    false,
                    "an unconditional repeat stopped with the count above zero, \
                     which it cannot do — the generator or the model is wrong",
                ),
                _ => {}
            }

            match (t.plan.ports.writes(), t.touched) {
                (true, false) => want(
                    false,
                    "no draw changed the scratch page, so an implementation that \
                     wrote nothing at all would have passed",
                ),
                (false, true) => want(
                    false,
                    "this instruction writes no memory, but the hardware left the \
                     scratch page changed",
                ),
                _ => {}
            }
        }
        assert!(
            untested.is_empty(),
            "\n{} string case(s) did not reach what they claim to test:\n{}\n",
            untested.len(),
            untested.join("\n")
        );

        // And the floating-point equivalent, over operand classes. Each of these
        // is a rule the SDM states separately from ordinary arithmetic, so a
        // case that never met one has not tested it, and passing without having
        // met it is the same empty agreement a packed compare on unrelated
        // operands gives.
        let mut unmet = Vec::new();
        for t in &self.float_reach {
            for (ok, what) in [
                (t.nan, "a NaN operand, so NaN propagation went untested"),
                (
                    t.infinity,
                    "an infinite operand, so the overflow and invalid-operation \
                     rules went untested",
                ),
                (
                    t.denormal,
                    "a denormal operand, so gradual underflow went untested",
                ),
                (
                    t.all_finite,
                    "a draw whose lanes were all ordinary finite numbers, so \
                     nothing checked the arithmetic itself",
                ),
            ] {
                if !ok {
                    unmet.push(format!(
                        "  {} ({}-bit lanes): no draw supplied {what}",
                        t.name, t.lanes
                    ));
                }
            }
        }
        assert!(
            unmet.is_empty(),
            "\n{} floating-point case(s) were never handed the operands that \
             separate them:\n{}\n",
            unmet.len(),
            unmet.join("\n")
        );

        // And the FMA equivalent, over operand *relations* rather than
        // operand classes. Every one of these is a relation under which two
        // different implementations of this family agree — the same operand
        // twice, an addend that is positive, a destination whose upper lanes
        // are already zero — so a run that never left them has compared two
        // implementations on exactly the inputs that cannot tell them apart.
        let weak: Vec<String> = self.fma_reach.iter().flat_map(FmaTally::unmet).collect();
        assert!(
            weak.is_empty(),
            "\n{} FMA case(s) ran on operand relations too weak to test \
             them:\n{}\n",
            weak.len(),
            weak.join("\n")
        );

        // And the masked equivalent, over mask *shapes*. A gather or a masked
        // move does nothing at all to an element whose mask bit is clear, so a
        // run that never disabled every element never asked what the whole
        // instruction does when there is nothing to do — which is the draw on
        // which a gather still has to clear its mask register and a masked store
        // still has to leave every byte alone. See [`MaskTally`].
        let unshaped: Vec<String> = self.mask_reach.iter().flat_map(MaskTally::unmet).collect();
        assert!(
            unshaped.is_empty(),
            "\n{} masked case(s) never saw the mask shapes that decide \
             them:\n{}\n",
            unshaped.len(),
            unshaped.join("\n")
        );

        // And the BCD equivalent, over the *input* conditions each adjust
        // branches on. These six instructions are the ones in this file that
        // most easily pass without testing anything: each is a conditional
        // correction that does nothing at all when its condition is false, so a
        // run whose draws all fell on one side agrees with the hardware however
        // wrong the other side is. `29c78cd` is the concrete version of that —
        // a wrong AAA/AAS adjustment that only shows when `AL + 6` carries out
        // of the byte, which needs a low nibble above 9 in the first place.
        let mut unreached = Vec::new();
        for t in &self.bcd_reach {
            let mut want = |ok: bool, what: &str| {
                if !ok {
                    unreached.push(format!("  {}: {what}", t.name));
                }
            };
            want(
                t.low_nibble_valid,
                "no draw had a low nibble of AL at or below 9, so the branch that \
                 leaves AL alone was never taken",
            );
            want(
                t.low_nibble_invalid,
                "no draw had a low nibble of AL above 9, so the adjustment itself \
                 never ran on account of the nibble",
            );
            want(
                t.af_clear,
                "no draw arrived with AF clear, so nothing distinguished the \
                 condition from one that ignores AF",
            );
            want(
                t.af_set,
                "no draw arrived with AF set, so the incoming-AF half of the \
                 condition went untested",
            );
            if t.reach == BcdReach::LowAndHighNibble {
                want(
                    t.al_at_most_99,
                    "no draw had AL at or below 0x99, so nothing distinguished the \
                     high-nibble correction from an unconditional one",
                );
                want(
                    t.al_above_99,
                    "no draw had AL above 0x99, so the high-nibble correction — the \
                     part that makes this a decimal adjust — never ran",
                );
            }
        }
        assert!(
            unreached.is_empty(),
            "\n{} BCD case(s) never reached the inputs their conditions turn \
             on:\n{}\n",
            unreached.len(),
            unreached.join("\n")
        );

        // And the decode-divergence equivalent. `decode::verify32` has already
        // pinned that each of those cases really is the instruction it names
        // when read as 32-bit code — that is the static half, and it is the half
        // that catches the failure mode the whole Mode32 design has. This is the
        // dynamic half: whether the draws could have separated a right
        // implementation from a wrong one at all. See [`Mode32Reach`].
        let thin: Vec<String> = self.mode32_reach.iter().filter_map(|t| t.unmet()).collect();
        assert!(
            thin.is_empty(),
            "\n{} mode-dependent case(s) ran on inputs too weak to test \
             them:\n{}\n",
            thin.len(),
            thin.join("\n")
        );

        // And the integer equivalent of the floating-point check above, over
        // *flag answers* rather than operand classes. A flag that came out the
        // same way on every draw of a case is a rule that case compared against
        // one answer, and the implementation that hard-wires it to that answer
        // passes. This is the founding bug of this whole harness — a wrong ADC
        // carry-out that survived a full hand-written suite — turned into
        // something the run itself can notice, and it is the integer half of
        // the oracle, which until now was the half with no reach tally at all.
        let one_sided: Vec<String> = self.int_reach.iter().flat_map(IntTally::unmet).collect();
        assert!(
            one_sided.is_empty(),
            "
{} integer case(s) never produced both answers of a flag rule they compare:
{}
",
            one_sided.len(),
            one_sided.join(
                "
"
            )
        );

        // And the same question one step earlier in the pipe: not what the
        // answer was, but what the engine was handed. A shift and a BMI
        // extraction have their rules stated over the operand that *selects*
        // the behaviour — a count of zero affects no flags, a count past the
        // mask is masked, a `BZHI` index at the width sets CF — so a run whose
        // draws never produced that operand compared those rules against
        // nothing at all, and did it while passing. See [`SelectorReach`].
        let unreached: Vec<String> = self
            .selector_reach
            .iter()
            .flat_map(SelectorTally::unmet)
            .collect();
        assert!(
            unreached.is_empty(),
            "
{} case(s) never drew an input class whose rule they claim to compare:
{}
",
            unreached.len(),
            unreached.join(
                "
"
            )
        );

        // And the compare families, over their *rosters*. Every check above
        // asks whether the draws could have separated a right implementation
        // from a wrong one; this one asks whether the cases could. A `CMPPD`
        // roster that runs EQ and stops proves almost nothing about the seven
        // predicates only the imm8 reaches — four of which are defined entirely
        // by their answer on a NaN, and two of which, NLT and NLE, are the ones
        // an implementation gets wrong by negating LT and LE. No number of
        // iterations reveals that the other seven were never assembled, so the
        // roster itself has to be the thing asserted on.
        let mut seen: BTreeMap<&'static str, u32> = BTreeMap::new();
        for p in &self.predicate_reach {
            *seen.entry(p.family).or_default() |= 1 << (p.imm & 7);
        }
        let partial: Vec<String> = seen
            .iter()
            .filter_map(|(family, mask)| {
                let missing: Vec<&str> = PREDICATES
                    .iter()
                    .filter(|(_, imm)| mask & (1 << imm) == 0)
                    .map(|(name, _)| *name)
                    .collect();
                (!missing.is_empty()).then(|| {
                    format!(
                        "  {family}: never run with predicate(s) {} — the imm8 is the \
                         only way to reach them, so nothing in this run tested them",
                        missing.join(", ")
                    )
                })
            })
            .collect();
        assert!(
            partial.is_empty(),
            "\n{} compare famil(y/ies) covered only part of the predicate \
             set:\n{}\n",
            partial.len(),
            partial.join("\n")
        );
    }
}

fn describe_input(case: &Case, input: &X86State) -> String {
    let mut s = String::from("  in : flags=");
    s.push_str(&input.flag_names());
    // A Mode32 case's upper eight are zero by construction, so printing them
    // would be eight columns of noise in front of the one that matters.
    let files = if case.mode32 { 8 } else { 16 };
    for (i, name) in GPR_NAMES.iter().enumerate().take(files) {
        if i == state::RSP_INDEX {
            continue;
        }
        s.push_str(&format!(" {name}={:#x}", input.gpr[i]));
    }
    s.push('\n');
    // The operands a vector case names. Without these a packed divergence
    // report says which lane moved but not what was in it, which is most of
    // what you need to reproduce one by hand.
    //
    // Three registers and not two: a three-operand VEX case — `vdpps xmm0,
    // xmm1, xmm2`, every masked form in `vex_vector_forms.rs` — has its second
    // source in XMM2, and with only the first two printed a divergence caused
    // by it is a report you cannot reason about. That is not hypothetical; it
    // is how the DPPD signed-zero bug in `dot_product` was found.
    if case.packed || case.ieee_inputs {
        s.push_str(&format!(
            "  xmm0={:#034x} xmm1={:#034x} xmm2={:#034x}\n",
            input.xmm[0], input.xmm[1], input.xmm[2]
        ));
    }
    s
}

/// Which lanes of a 128-bit result disagree, and by what. Two hex blobs on
/// their own leave the reader counting nibbles to find the lane that moved,
/// which is the whole question for a packed divergence.
fn lane_diff(lanes: u32, native: u128, emulated: u128) -> String {
    let width = (lanes / 4) as usize;
    let bad: Vec<String> = (0..128 / lanes)
        .filter(|&l| lane_of(native, lanes, l) != lane_of(emulated, lanes, l))
        .map(|l| {
            format!(
                "[{l}] hw={:0width$x} remu={:0width$x}",
                lane_of(native, lanes, l),
                lane_of(emulated, lanes, l),
            )
        })
        .collect();
    if bad.len() as u32 == 128 / lanes {
        format!("all {} disagree; {}", bad.len(), bad.join(" "))
    } else {
        bad.join(" ")
    }
}

/// Which lanes of an approximated 128-bit result disagree by more than the
/// architecture allows, and by how much. Empty means the two results are both
/// legal answers to the same question. See [`Approx`].
///
/// Single-precision lanes throughout, because `RCP*` and `RSQRT*` have no
/// double-precision form: SSE never gained `RCPPD`, and code that wants an
/// approximate double reciprocal computes one from the single-precision seed.
fn approx_lane_diff(approx: Approx, native: u128, emulated: u128) -> Vec<String> {
    (0..4u32)
        .filter_map(|lane| {
            let hw = lane_of(native, 32, lane) as u32;
            let remu = lane_of(emulated, 32, lane) as u32;
            if hw == remu {
                return None;
            }
            let complaint = if approx == Approx::LowLaneOnly && lane != 0 {
                "this scalar form must copy the destination's bits here unchanged".to_string()
            } else {
                let (h, r) = (f32::from_bits(hw), f32::from_bits(remu));
                if !h.is_finite() || !r.is_finite() || h == 0.0 || r == 0.0 {
                    "a NaN, an infinity or a zero, every one of which the SDM's \
                     result table for this instruction pins exactly"
                        .to_string()
                } else {
                    let rel = ((f64::from(h) - f64::from(r)) / f64::from(r)).abs();
                    if rel <= APPROX_RELATIVE_ERROR {
                        return None;
                    }
                    format!(
                        "relative error {rel:.3e} exceeds the SDM's bound of \
                         {APPROX_RELATIVE_ERROR:.3e}"
                    )
                }
            };
            Some(format!("[{lane}] hw={hw:08x} remu={remu:08x}: {complaint}"))
        })
        .collect()
}

/// Whether an x87 transcendental's stored `m64fp` disagrees with the hardware
/// by more than the architecture leaves open, and how. `None` means the two are
/// both legal answers to the same question. See [`TRANSCENDENTAL_BOUND`] for
/// what that claim is worth.
fn transcendental_diff(hardware: f64, remu: f64, compare_value: bool) -> Option<String> {
    if hardware.to_bits() == remu.to_bits() {
        return None;
    }
    // Two zeros that differ differ in their *sign*, which is specified. This
    // has to be settled before the floor below, which any pair of zeros would
    // otherwise slip through.
    let signed_zero = hardware == 0.0 && remu == 0.0;

    // The subnormal noise floor — see [`TRANSCENDENTAL_FLOOR`] for why a
    // finite pair this close is the stack's width showing through rather than a
    // finding.
    if !signed_zero
        && hardware.is_finite()
        && remu.is_finite()
        && (hardware - remu).abs() <= TRANSCENDENTAL_FLOOR
    {
        return None;
    }

    // The specified rows. A NaN, an infinity or a zero on *either* side is a
    // row the SDM pins exactly, so a disagreement there is a disagreement
    // whatever the magnitudes involved — and `-0.0` against `+0.0` is one of
    // them, which is why this compares bits rather than values.
    if !hardware.is_finite() || !remu.is_finite() || hardware == 0.0 || remu == 0.0 {
        return Some(format!(
            "hw={hardware:e} ({:016x}) remu={remu:e} ({:016x}): a NaN, an infinity or a zero, every one of which the SDM's special-value table for this instruction pins exactly",
            hardware.to_bits(),
            remu.to_bits()
        ));
    }
    if !compare_value {
        return None;
    }
    let relative = ((hardware - remu) / remu).abs();
    if relative <= TRANSCENDENTAL_BOUND {
        return None;
    }
    Some(format!(
        "hw={hardware:e} remu={remu:e}: relative difference {relative:.3e} exceeds the declared bound of {TRANSCENDENTAL_BOUND:.3e}"
    ))
}

/// Name a witness value, so a branch disagreement reads as one.
fn branch_side(value: u64) -> String {
    match value {
        BRANCH_TAKEN => "taken".to_string(),
        BRANCH_NOT_TAKEN => "not-taken".to_string(),
        other => format!("neither ({other:#x})"),
    }
}

fn compare(
    case: &Case,
    input: &X86State,
    native: &X86State,
    emulated: &X86State,
    native_stack: &[u8],
    emulated_stack: &[u8],
    end_rip: u64,
) -> Option<String> {
    // What is worth comparing depends on the input as well as the case: a shift
    // count past the operand width, for example, leaves CF undefined.
    let defined = case.flags_for(input);
    let gpr_mask = case.gpr_mask();
    let mut lines = Vec::new();

    // The sequence's two paths converge on the byte after the blob. Stopping
    // anywhere else means remu64 branched somewhere the sequence never can, or
    // ran away and hit the step backstop — either way the state below was
    // captured mid-flight and the register diff would be a red herring.
    let expected_end = remu::CODE_BASE + case.executed().len() as u64;
    if end_rip != expected_end {
        lines.push(format!(
            "  end : remu64 stopped at {end_rip:#x}, expected {expected_end:#x}"
        ));
    }

    // How many of each register file the oracle actually measured. In 32-bit
    // mode R8-R15 and XMM8-XMM15 do not exist, so the excursion neither loads
    // nor captures them and there is no hardware answer to compare with; what
    // remu64 did with them is checked separately, and much more weakly, below.
    let files = if case.mode32 { 8 } else { 16 };

    for i in 0..files {
        if native.gpr[i] & gpr_mask != emulated.gpr[i] & gpr_mask {
            if case.branch && i == WITNESS_REG {
                lines.push(format!(
                    "  branch: hardware={}  remu64={}",
                    branch_side(native.gpr[i]),
                    branch_side(emulated.gpr[i])
                ));
                continue;
            }
            lines.push(format!(
                "  {:>3}: hardware={:#018x}  remu64={:#018x}",
                GPR_NAMES[i], native.gpr[i], emulated.gpr[i]
            ));
        }
    }

    // The rounding mode the whole floating-point comparison is predicated on.
    // What is checked here is that the *hardware* ran in the mode the harness
    // installed and that the instruction under test did not change it. The
    // engine's own rounding control is an input rather than an output; the six
    // bits below these are the outputs, and they are compared separately.
    if native.mxcsr & MXCSR_MODE != input.mxcsr & MXCSR_MODE {
        lines.push(format!(
            "  mxcsr: hardware left the rounding mode at {:#06x}, the run installed {:#06x}",
            native.mxcsr & MXCSR_MODE,
            input.mxcsr & MXCSR_MODE
        ));
    }

    // MXCSR[5:0]: the sticky exception flags. Every SSE and AVX floating-point
    // instruction has these as a second output, and until task 102 the engine
    // produced none of them and the harness compared none of them - not a
    // narrowed comparison but an absent one. Which cases compare them, and the
    // recorded reason for each that does not, is `mxcsr_sticky.rs`; the default
    // there is to compare, so a family the engine does not model goes red
    // rather than quiet.
    let native_sticky = native.mxcsr & mxcsr_sticky::STICKY;
    let emulated_sticky = emulated.mxcsr & mxcsr_sticky::STICKY;
    mxcsr_sticky::note(case, native_sticky, emulated_sticky);
    if mxcsr_sticky::compares(case) && native_sticky != emulated_sticky {
        lines.push(format!(
            "  mxcsr[5:0]: hardware={}  remu64={}",
            mxcsr_sticky::spell(native_sticky),
            mxcsr_sticky::spell(emulated_sticky),
        ));
    }

    // NOT AN ORACLE COMPARISON. Everything else in this function pits remu64
    // against the silicon; these two loops pit remu64 against its own input,
    // because in 32-bit mode there is no silicon to ask. R8-R15 and XMM8-XMM15
    // are not merely unmeasured here, they are architecturally absent: no
    // 32-bit encoding can name them, the excursion cannot load or capture them,
    // and `assert_mode32_expressible` requires the shared input to hold zero in
    // them precisely so that neither engine is handed something the other was
    // not.
    //
    // So this catches exactly one thing — a remu64 Mode32 path that writes a
    // register the mode does not have — and it is weaker than every other check
    // in this file in two ways worth stating plainly: the value it compares
    // against is zero rather than a drawn one, and nothing independent
    // corroborates it. A green run here is not evidence that remu64 agrees with
    // hardware about the upper registers. Nothing can be, by this route.
    if case.mode32 {
        // `i` indexes gpr, xmm and GPR_NAMES together — not a single-slice loop.
        #[allow(clippy::needless_range_loop)]
        for i in files..16 {
            if emulated.gpr[i] != input.gpr[i] {
                lines.push(format!(
                    "  {:>3}: remu64 wrote {:#018x} to a register 32-bit mode does not \
                     have (input {:#018x}); no hardware counterpart",
                    GPR_NAMES[i], emulated.gpr[i], input.gpr[i]
                ));
            }
            if emulated.xmm[i] != input.xmm[i] {
                lines.push(format!(
                    "  xmm{i}: remu64 wrote {:#034x} to a register 32-bit mode does not \
                     have (input {:#034x}); no hardware counterpart",
                    emulated.xmm[i], input.xmm[i]
                ));
            }
        }
    }

    for i in 0..files {
        // The destination of an approximation case is held to the SDM's error
        // bound instead of to equality — and only that one register, and only
        // for a case that declared itself. Every other register, including the
        // sources, still has to match bit for bit.
        match case.approx {
            Some(approx) if i == DEST_XMM => {
                let bad = approx_lane_diff(approx, native.xmm[i], emulated.xmm[i]);
                if !bad.is_empty() {
                    lines.push(format!(
                        "  xmm{i}: hardware={:#034x}  remu64={:#034x}\n        {}",
                        native.xmm[i],
                        emulated.xmm[i],
                        bad.join("\n        ")
                    ));
                }
            }
            _ if native.xmm[i] != emulated.xmm[i] => {
                lines.push(format!(
                    "  xmm{i}: hardware={:#034x}  remu64={:#034x}\n        lanes: {}",
                    native.xmm[i],
                    emulated.xmm[i],
                    lane_diff(case.lanes, native.xmm[i], emulated.xmm[i])
                ));
            }
            _ => {}
        }
        // The upper half exists only for a case that declared itself 256 bits
        // wide; for every other case it is zero on both sides by construction,
        // and comparing it would assert something neither engine was asked.
        //
        // The destination's upper half of an approximation case is held to the
        // same error bound as its lower half, and for the same reason: a
        // 256-bit `VRCPPS` approximates all eight lanes, not the low four. The
        // bound applies to the *destination* register, not to the low 128 bits
        // of it. Every other register's upper half, including the sources',
        // still has to match bit for bit.
        if case.wide {
            match case.approx {
                Some(approx) if i == DEST_XMM => {
                    let bad = approx_lane_diff(approx, native.ymm_hi[i], emulated.ymm_hi[i]);
                    if !bad.is_empty() {
                        lines.push(format!(
                            "  ymm{i}.hi: hardware={:#034x}  remu64={:#034x}\n            {}",
                            native.ymm_hi[i],
                            emulated.ymm_hi[i],
                            bad.join("\n            ")
                        ));
                    }
                }
                _ if native.ymm_hi[i] != emulated.ymm_hi[i] => {
                    lines.push(format!(
                        "  ymm{i}.hi: hardware={:#034x}  remu64={:#034x}\n            lanes: {}",
                        native.ymm_hi[i],
                        emulated.ymm_hi[i],
                        lane_diff(case.lanes, native.ymm_hi[i], emulated.ymm_hi[i])
                    ));
                }
                _ => {}
            }
        }
    }

    // DF is compared for every case regardless of what the instruction defines.
    // For all but two rosters that is because nothing writes it: it goes in as
    // an input and has to come back out unchanged, and a string operation that
    // consumed the direction flag by clearing it would otherwise pass. The two
    // that *do* write it — `final_forms.rs`'s `CLD` and `STD` — are covered by
    // the same line rather than by a new one: both engines are handed the same
    // input DF, both are expected to leave the architectural value behind, and
    // comparing it unconditionally is exactly the check those two rows want.
    let defined = defined | DF;
    let native_flags = native.rflags & defined;
    let emulated_flags = emulated.rflags & defined;
    if native_flags != emulated_flags {
        let n = X86State {
            rflags: native_flags,
            ..X86State::zeroed()
        };
        let e = X86State {
            rflags: emulated_flags,
            ..X86State::zeroed()
        };
        lines.push(format!(
            "  flags: hardware={}  remu64={}  (comparing {})",
            n.flag_names(),
            e.flag_names(),
            X86State {
                rflags: defined,
                ..X86State::zeroed()
            }
            .flag_names()
        ));
    }

    // A transcendental's slot is compared as a number under the bound, and its
    // bytes are then held out of the exact comparison below — only its bytes.
    let mut field_checked = vec![false; native_stack.len()];
    for slot in &case.approx_slots {
        let at = (STACK_OFF as i32 + slot.offset) as usize - STACK_LO;
        let read = |bytes: &[u8]| {
            f64::from_bits(u64::from_le_bytes(
                bytes[at..at + 8].try_into().expect("eight bytes"),
            ))
        };
        if let Some(complaint) =
            transcendental_diff(read(native_stack), read(emulated_stack), slot.compare_value)
        {
            lines.push(format!("  st  : [{:#x}] {complaint}", STACK_LO + at));
        }
        field_checked[at..at + 8].fill(true);
    }

    // This is not a masked byte comparison: a missing write or two equally
    // wrong words must both fail. The standalone mask test also checks the
    // processor's measured word against CPUID and the guest's declared ISA.
    for &at in &case.saved_mask_slots {
        static HOST_MASK: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
        let host = *HOST_MASK.get_or_init(mxcsr_mask::host_mxcsr_mask);
        const GUEST: u32 = 0x0000_ffff;
        let word = |stack: &[u8]| u32::from_le_bytes(stack[at..at + 4].try_into().unwrap());
        let (actual_host, actual_guest) = (word(native_stack), word(emulated_stack));
        if actual_host != host || actual_guest != GUEST {
            lines.push(format!(
                "  MXCSR_MASK [{:#x}]: hardware={actual_host:#010x} expected={host:#010x}; remu64={actual_guest:#010x} expected={GUEST:#010x}",
                STACK_LO + at
            ));
        }
        field_checked[at..at + 4].fill(true);
    }

    // Whatever the instruction wrote to the scratch page must match byte for
    // byte. For a non-writing case this asserts that neither engine scribbles
    // where it should not; for a string case it is the check that actually
    // catches a miscounted copy, whose registers can look entirely plausible.
    let bad: Vec<usize> = (0..native_stack.len())
        .filter(|&i| !field_checked[i] && native_stack[i] != emulated_stack[i])
        .collect();
    if let (Some(first), Some(last)) = (bad.first(), bad.last()) {
        lines.push(format!(
            "  mem : {} byte(s) differ over [{:#x}, {:#x}], first at {:#x}: \
             hardware={:#04x} remu64={:#04x}",
            bad.len(),
            STACK_LO + first,
            STACK_LO + last,
            STACK_LO + first,
            native_stack[*first],
            emulated_stack[*first]
        ));
    }

    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n") + "\n")
    }
}

/// The stub is intricate enough that it needs its own test: if the
/// save/load/capture scaffolding were wrong, every comparison below it would
/// be meaningless. NOP touches nothing, so the state must survive it exactly.
#[test]
fn oracle_stub_round_trips_state_through_a_nop() {
    let mut oracle = NativeOracle::new();
    oracle.compile(&[0x90], false).unwrap();

    let rsp = oracle.stack_pointer();
    let mut rng = Rng::new(0xA5A5_1234);
    let stack = vec![0u8; STACK_HI - STACK_LO];

    for _ in 0..64 {
        let input = gen_state(&mut rng, rsp, DEFAULT_LANES, LaneKind::Int, false);
        let (out, _) = oracle.run(&input, &stack);
        // `i` indexes gpr, xmm and GPR_NAMES together — not a single-slice loop.
        #[allow(clippy::needless_range_loop)]
        for i in 0..16 {
            assert_eq!(
                out.gpr[i], input.gpr[i],
                "nop must not change {}",
                GPR_NAMES[i]
            );
            assert_eq!(out.xmm[i], input.xmm[i], "nop must not change xmm{i}");
        }
        assert_eq!(
            out.rflags & state::STATE_FLAGS,
            input.rflags & state::STATE_FLAGS,
            "nop must not change flags"
        );
    }
}

/// The vector half of the same argument. A stub that loaded XMM but captured
/// the *host's* registers, or captured before the instruction ran, would still
/// round-trip a NOP — every value would simply be whatever the load left there.
/// PXOR XMM0, XMM0 has a known answer that is not its input, so it separates
/// "the stub moved my value through" from "the stub observed a vector result".
#[test]
fn oracle_stub_observes_a_vector_effect() {
    let mut oracle = NativeOracle::new();
    oracle.compile(&[0x66, 0x0F, 0xEF, 0xC0], false).unwrap(); // pxor xmm0, xmm0

    let mut input = X86State::zeroed();
    input.gpr[state::RSP_INDEX] = oracle.stack_pointer();
    for (i, xmm) in input.xmm.iter_mut().enumerate() {
        *xmm = 0x1111_2222_3333_4444_5555_6666_7777_8888u128 + i as u128;
    }
    let (out, _) = oracle.run(&input, &vec![0u8; STACK_HI - STACK_LO]);

    assert_eq!(out.xmm[0], 0, "pxor xmm0,xmm0 must zero xmm0");
    for i in 1..16 {
        assert_eq!(
            out.xmm[i], input.xmm[i],
            "pxor xmm0,xmm0 must not disturb xmm{i}"
        );
    }
}

/// And the other half of the scaffolding: the stub must actually *observe* a
/// result, not silently hand back the input. `stc` sets CF and nothing else.
#[test]
fn oracle_stub_observes_an_effect() {
    let mut oracle = NativeOracle::new();
    oracle.compile(&[0xF9], false).unwrap(); // stc

    let mut input = X86State::zeroed();
    input.gpr[state::RSP_INDEX] = oracle.stack_pointer();
    let (out, _) = oracle.run(&input, &vec![0u8; STACK_HI - STACK_LO]);

    assert_eq!(
        out.rflags & CF,
        CF,
        "stc must set CF on the hardware oracle"
    );
}

// ---------------------------------------------------------------------------
// The same three arguments for the Mode32 stub, which is newer and more
// delicate: it leaves long mode, runs the instruction in a segment the OS keeps
// for 32-bit user code, and comes back. Nothing may be built on it until it has
// been shown to carry state across that boundary, to observe a result rather
// than echo its input, and to have genuinely been in 32-bit mode.
// ---------------------------------------------------------------------------

/// The round trip. NOP touches nothing, so every one of the eight GPRs, the
/// eight XMMs and the flags must survive the excursion exactly — which is a
/// stronger claim here than it is for the 64-bit stub, because between the load
/// and the capture the processor changes mode twice and the stack is swapped
/// out and back underneath the state.
///
/// A stub that captured its own *inputs* rather than the run's outputs would
/// pass this and every comparison built on it; `stc` and `daa` below are what
/// rule that out.
#[test]
fn mode32_stub_round_trips_state_through_a_nop() {
    if !mode32::host_supports_mode32() {
        return;
    }
    let mut oracle = Mode32Oracle::new();
    oracle.compile(&[0x90]).unwrap();

    let rsp = oracle.stack_pointer();
    let mut rng = Rng::new(0xA5A5_1234);
    let stack = vec![0u8; STACK_HI - STACK_LO];

    for _ in 0..64 {
        let input = narrow_to_mode32(&gen_state(
            &mut rng,
            rsp,
            DEFAULT_LANES,
            LaneKind::Int,
            false,
        ));
        let (out, out_stack) = oracle.run(&input, &stack);
        // `i` indexes gpr, xmm and GPR_NAMES together — not a single-slice loop.
        #[allow(clippy::needless_range_loop)]
        for i in 0..8 {
            assert_eq!(
                out.gpr[i], input.gpr[i],
                "nop must not change {}",
                GPR_NAMES[i]
            );
            assert_eq!(out.xmm[i], input.xmm[i], "nop must not change xmm{i}");
        }
        assert_eq!(
            out.rflags & state::STATE_FLAGS,
            input.rflags & state::STATE_FLAGS,
            "nop must not change flags"
        );
        // Compared whole rather than through `MXCSR_MODE`: the mode bits of the
        // default MXCSR are all zero, so a masked comparison would be satisfied
        // by an output slot the stub never wrote. NOP raises no SSE exception,
        // so the entire word must come back as it went in.
        assert_eq!(
            out.mxcsr, input.mxcsr,
            "nop must not change MXCSR, and the excursion must carry it both ways"
        );
        // The excursion's own control flow — the far-return frame and the
        // PUSHFD that captures the result — must land outside the window both
        // engines compare, or every case would report a memory divergence the
        // instruction did not cause.
        assert_eq!(
            out_stack, stack,
            "the excursion must not write into the compared stack window"
        );
    }
}

/// The other half of the scaffolding argument: the stub must *observe* a
/// result, not hand back what it was given. `stc` sets CF and nothing else, so
/// it separates "the excursion moved my flags through" from "the excursion
/// watched an instruction run".
#[test]
fn mode32_stub_observes_an_effect() {
    if !mode32::host_supports_mode32() {
        return;
    }
    let mut oracle = Mode32Oracle::new();
    oracle.compile(&[0xF9]).unwrap(); // stc

    let mut input = X86State::zeroed();
    input.gpr[state::RSP_INDEX] = oracle.stack_pointer();
    assert_eq!(
        input.rflags & CF,
        0,
        "the input must not already have CF set"
    );

    let (out, _) = oracle.run(&input, &vec![0u8; STACK_HI - STACK_LO]);

    assert_eq!(
        out.rflags & CF,
        CF,
        "stc must set CF on the compatibility-mode oracle"
    );
}

/// The one that cannot pass by accident.
///
/// `DAA` is opcode `0x27`, and in 64-bit mode `0x27` is not an instruction at
/// all — it is the `ES` segment prefix's old encoding, and the processor raises
/// #UD for it. So there is no arrangement of a *64-bit* stub, however wrong,
/// that produces the SDM's answer here: it either faults and takes the process
/// with it, or the excursion really did put the CPU in 32-bit mode.
///
/// The two vectors are the two halves of the SDM's definition, which is why
/// there are two. Both start from AF=0 and CF=0:
///
/// - `AL=0x0A` exercises only the first correction — the low nibble exceeds 9,
///   so 6 is added and AF is set — and leaves CF clear, because `old_AL` is
///   below `0x99`.
/// - `AL=0x9A` exercises both — after the first correction `old_AL > 0x99`, so
///   `0x60` is added as well, the result wraps to zero and CF is set.
///
/// EAX carries a marker in its upper three bytes that DAA is defined not to
/// touch, so the case also pins that the excursion transfers a *register* and
/// not just the byte the instruction reads.
#[test]
fn mode32_stub_runs_an_instruction_that_only_exists_in_32bit_mode() {
    if !mode32::host_supports_mode32() {
        return;
    }
    let mut oracle = Mode32Oracle::new();
    oracle.compile(&[0x27]).unwrap(); // daa

    const MARKER: u64 = 0x00BA_DC00;
    let stack = vec![0u8; STACK_HI - STACK_LO];

    for (al_in, al_out, cf_out) in [(0x0Au64, 0x10u64, 0u64), (0x9A, 0x00, CF)] {
        let mut input = X86State::zeroed();
        input.gpr[state::RSP_INDEX] = oracle.stack_pointer();
        input.gpr[state::RAX_INDEX] = MARKER | al_in;
        assert_eq!(
            input.rflags & (CF | AF),
            0,
            "both vectors are defined from AF=0 and CF=0"
        );

        let (out, _) = oracle.run(&input, &stack);

        assert_eq!(
            out.gpr[state::RAX_INDEX],
            MARKER | al_out,
            "daa on AL={al_in:#04x} must give AL={al_out:#04x} and leave the \
             rest of EAX alone"
        );
        assert_eq!(
            out.rflags & CF,
            cf_out,
            "daa on AL={al_in:#04x} must leave CF={}",
            cf_out != 0
        );
        assert_eq!(
            out.rflags & AF,
            AF,
            "daa on AL={al_in:#04x} adjusts the low nibble, so it must set AF"
        );
    }
}

mod segment_override_regression;

#[cfg(test)]
mod profile_mask_controls {
    use super::*;

    #[test]
    fn exact_profile_words_do_not_exempt_neighbors_or_unwritten_slots() {
        let state = X86State::zeroed();
        let ordinary = Case::new("control", vec![0x90]);
        let save = Case::new("control", vec![0x90]).with_saved_mask(-0x500);
        let at = save.saved_mask_slots[0];
        let host = mxcsr_mask::host_mxcsr_mask();
        let mut hw = vec![0xa5; STACK_HI - STACK_LO];
        let mut guest = hw.clone();
        let check = |case: &Case, hw: &[u8], guest: &[u8]| {
            compare(case, &state, &state, &state, hw, guest, remu::CODE_BASE + 1)
        };
        assert!(check(&save, &hw, &guest).unwrap().contains("MXCSR_MASK"));
        hw[at..at + 4].copy_from_slice(&host.to_le_bytes());
        guest[at..at + 4].copy_from_slice(&0xffffu32.to_le_bytes());
        assert!(check(&save, &hw, &guest).is_none());
        for byte in 0..4 {
            guest[at + byte] ^= 1;
            assert!(check(&save, &hw, &guest).unwrap().contains("MXCSR_MASK"));
            guest[at + byte] ^= 1;
            hw[at + byte] ^= 1;
            assert!(check(&save, &hw, &guest).unwrap().contains("MXCSR_MASK"));
            hw[at + byte] ^= 1;
        }
        for neighbor in [at - 1, at + 4] {
            guest[neighbor] ^= 1;
            assert!(check(&save, &hw, &guest).unwrap().contains("mem :"));
            guest[neighbor] ^= 1;
        }
        guest[at..at + 4].copy_from_slice(&(host ^ (1 << 17)).to_le_bytes());
        assert!(check(&ordinary, &hw, &guest).unwrap().contains("mem :"));
    }
}

#[test]
fn a_zero_count_cannot_hide_a_wrong_upper_half_in_the_comparator() {
    let plan = StringPlan {
        elem: 1,
        ports: strings::Ports::Copy,
        repeat: Repeat::Always,
        addr_bits: 32,
        mode32: false,
    };
    let case = Case::string("addr32 rep movsb", vec![0x67, 0xf3, 0xa4], plan);
    let end = remu::CODE_BASE + 3;
    let mut state = X86State::zeroed();
    state.gpr[state::RCX_INDEX] = 0x1234_5678_0000_0000;
    assert!(compare(&case, &state, &state, &state, &[], &[], end).is_none());
    for reg in [state::RCX_INDEX, state::RSI_INDEX, state::RDI_INDEX] {
        for bit in 32..64 {
            let mut corrupted = state;
            corrupted.gpr[reg] ^= 1u64 << bit;
            assert!(
                compare(&case, &state, &state, &corrupted, &[], &[], end).is_some(),
                "unchecked GPR {reg} bit {bit}"
            );
        }
    }
}

#[cfg(test)]
mod fault_access_controls {
    use super::*;
    use remu64::{
        AccessKind, EmulatorError, Engine, EngineMode, Permission, Register,
        memory::MemoryTrait as _,
    };
    pub(super) fn event(access: Option<(u64, u64)>) -> veh::HostFault {
        veh::HostFault {
            code: 0xc000_0005,
            in_stub: true,
            offset: 0x431,
            address: 0x4000_0431,
            rip: 0x4000_0432,
            rcx: 0,
            rsi: 0,
            rdi: 0,
            rax: 0,
            rsp: None,
            eflags: 0,
            cs: 0,
            ss: 0,
            access: access.map(|(kind, address)| veh::HostAccess { kind, address }),
        }
    }

    #[test]
    fn streamed_witness_and_verdict_keep_the_operation_and_data_byte() {
        for (raw, want) in [
            (Some((0, 0)), "access=read(0) data_address=0x0"),
            (Some((1, 0x800)), "access=write(1) data_address=0x800"),
            (
                Some((8, 0x4000_0431)),
                "access=execute(8) data_address=0x40000431",
            ),
            (
                Some((17, u64::MAX)),
                "access=unknown(17) data_address=0xffffffffffffffff",
            ),
            (None, "access=unreported"),
        ] {
            let f = event(raw);
            let mut stderr = Vec::new();
            write_native_witness(&mut stderr, format_args!("phase=setup"), &f).unwrap();
            let msg = fault_divergence(&Case::new("fixture", vec![0x90]), Some(f), None).unwrap();
            for text in [std::str::from_utf8(&stderr).unwrap(), &msg] {
                for field in [
                    want,
                    "ExceptionAddress=0x40000431",
                    "RIP=0x40000432",
                    "stub_offset=0x431",
                ] {
                    assert!(text.contains(field), "{field} missing from {text}");
                }
                assert_eq!(text.contains("data_address="), raw.is_some());
            }
        }
        let non_av = veh::HostFault {
            code: 0xc000_001d,
            ..event(Some((1, 42)))
        };
        assert!(!fault_evidence(&non_av).contains("data_address="));
    }

    #[test]
    fn a_pinned_data_fault_cannot_pass_on_an_unrelated_refusal() {
        let pc = 0x10000;
        for (bytes, reg, expected, raw, kind) in [
            (
                &[0x67, 0x8b, 0x07][..],
                Register::EBX,
                0x800,
                0,
                AccessKind::Read,
            ),
            (
                &[0x67, 0x89, 0x46, 0x10][..],
                Register::EBP,
                0x810,
                1,
                AccessKind::Write,
            ),
            (
                &[0x67, 0xff, 0x30][..],
                Register::EBX,
                0x800,
                0,
                AccessKind::Read,
            ),
        ] {
            let case = Case::mode32("fixture", bytes.to_vec()).faulting_at(kind, expected);
            // Ordinary emulated memory only; no native exception is induced.
            let mut e = Engine::new(EngineMode::Mode32);
            e.memory.map(pc, 4096, Permission::ALL).unwrap();
            e.memory.write(pc, bytes).unwrap();
            e.reg_write(reg, 0x1234_0800);
            e.reg_write(Register::ESP, pc + 2048);
            let actual = e.emu_start(pc, pc + bytes.len() as u64, 0, 1).unwrap_err();
            assert!(
                matches!(actual,EmulatorError::UnmappedMemory{address,kind:k,..} if address==expected && k==kind)
            );
            let f = event(Some((raw, expected)));
            assert!(fault_divergence(&case, Some(f), Some(&actual)).is_none());
            let denied = EmulatorError::PermissionDenied {
                address: expected,
                size: 4,
                kind,
            };
            assert!(fault_divergence(&case, Some(f), Some(&denied)).is_none());
            for bad in [
                event(None),
                event(Some((8, expected))),
                event(Some((99, expected))),
                event(Some((raw, expected + 1))),
                veh::HostFault {
                    code: 0xc000_001d,
                    ..f
                },
            ] {
                assert!(
                    fault_divergence(&case, Some(bad), Some(&actual)).is_some(),
                    "wrong native capture accepted"
                );
            }
            for bad in [
                EmulatorError::UnsupportedInstruction("unimplemented".into()),
                EmulatorError::InvalidOpcode,
                EmulatorError::UnmappedMemory {
                    address: expected + 1,
                    size: 4,
                    kind,
                },
                EmulatorError::UnmappedMemory {
                    address: expected,
                    size: 4,
                    kind: AccessKind::Fetch,
                },
            ] {
                assert!(
                    fault_divergence(&case, Some(f), Some(&bad)).is_some(),
                    "wrong guest error accepted"
                );
            }
            let neighbor = EmulatorError::UnmappedMemory {
                address: expected + 1,
                size: 4,
                kind,
            };
            assert!(
                fault_divergence(
                    &case,
                    Some(event(Some((raw, expected + 1)))),
                    Some(&neighbor)
                )
                .is_some(),
                "matching the same wrong byte must not pass"
            );
        }
    }
}
