# remu64: turning "every instruction a modern compiler emits" into a number

Measured 2026-09-02 against the working tree at `D:\GitHub\Rust_Projects\remu64`.
**Read-only on the repository. Nothing here was written into the repo.**

Artefacts, all in this scratchpad directory:

| file | what it is |
| --- | --- |
| `surface/` | the measurement tool (Rust, `iced-x86` + `remu64` as a path dep) |
| `fmacheck/` | the `mul_add` fusion / MXCSR experiment |
| `deep.txt` | the full deep run (59 x64 binaries + 43 SysWOW64 binaries) |
| `census_sys32.txt` | EVEX/FMA census over **all 3,525** PE files in `System32` |
| `census_wow64.txt` | the same over **all 2,112** PE files in `SysWOW64` |
| `deep64.list` / `deep32.list` / `sys32w.list` / `wow64w.list` | the samples |

Run them again with:

```
surface/target/release/surface.exe @deep64.list @deep32.list      # deep run
surface/target/release/surface.exe --census @sys32w.list          # census
surface/target/release/surface.exe --why 62f1740958c2 64          # one encoding
fmacheck/target/release/fmacheck.exe
```

---

## 0. State of the tree when this was measured — read this first

`git log` moved **twice during** this session. When the deep run was taken, HEAD was
`9391cba P1.5: measure the whole surface, and find EVEX running as VEX` with the tree
mid-edit (`M remu64/src/engine.rs +13`, plus untracked `remu64/src/engine/evex.rs` and
`remu64/tests/evex_guard_test.rs`). By the time this file was written that work had
landed as **`a7ebfff P1.6: refuse the EVEX features no handler models`**, and the tree is
clean again.

So every number below is measured against **`a7ebfff`'s content** — P1.6 included. Probed by hand:

| encoding | outcome |
| --- | --- |
| `vaddps xmm0{k1},xmm1,xmm2` (EVEX.128, masked) | refused — *"carries an EVEX opmask register … does not model"* |
| `vaddps xmm0,xmm1,dword bcst [rax]` | refused — *"carries an EVEX embedded broadcast (EVEX.b)"* |
| `vaddps zmm…{er}` | refused — *"embedded rounding control, a 512-bit ZMM operand"* |
| `vaddps xmm0,xmm1,xmm2` (EVEX.128, **unmasked**) | runs |
| `vpxorq xmm0{k1},xmm1,xmm2` | runs (remu64 models this one's mask) |

So the refusal is per-feature and per-handler exactly as P1.6 asked. **P1.6 is done**;
~~`docs/plans/production.md` still lists it as `[ ]` and "the most urgent thing in this
plan", which is now stale.~~ **Corrected 2026-09-05: that sentence has itself gone stale, in the
good direction — `production.md` marks P1.6 `[x]` and carries the decision.** The EVEX numbers
below — and only they — depend on that commit.

---

## 1. Method, and what it can and cannot support

### The sample

* **x64:** 59 binaries — 50 from `C:\Windows\System32` (`ntdll`, `kernelbase`, `ucrtbase`,
  `combase`, `shell32`, `mshtml`, `edgehtml`, `chakra`, `jscript9`, `d3d11`, `DirectML`,
  `onnxruntime`, `bcryptprimitives`, `smartscreen`, …), 5 Rust toolchain binaries
  (`rustc_driver.dll` — 26.6M instructions on its own — `cargo.exe`, `rust-analyzer.exe`,
  `std-*.dll`, `rustc.exe`), and this repo's `target/release/rdex.exe`.
  **66,784,910 instructions in 830,824 functions.** *(2026-09-05: the sample list is now
  checked in as `remu64-coverage/samples/deep64.list`, and 58 of its 59 paths are present on
  this host — `?target/release/rdex.exe` is marked optional and absent unless `rdex` has been
  release-built. The current counts are 66,400,365 instructions in 826,553 functions; the
  difference is that one binary plus Windows updates to the others.)*
* **x86:** 43 `SysWOW64` counterparts. **32,278,742 instructions** (linear sweep).
* **Census (breadth only):** every PE in `System32` (3,525 files, 345.7M instructions) and
  `SysWOW64` (2,112 files, 283.5M instructions).

### Disassembly

* **x64: function-scoped, not linear.** The `.pdata` exception directory lists a
  RUNTIME_FUNCTION `(begin_rva, end_rva)` for essentially every MSVC/LLVM x64 function, so
  the sweep walks *only* real function extents. This is strictly better than "start from
  exports" — it reaches static and non-exported functions too. Both sweeps were run and
  compared: the linear one adds ~12% more "instructions", almost all `int3` padding
  (6.7M of them) and data-in-code.
* **x86: linear only.** 32-bit PEs carry no `.pdata`. This is the weak measurement and it
  is quantified rather than hand-waved (§3.3).

### "Does it dispatch?" — by execution, not by reading `engine.rs`

Reusing `tests/cpuid_honesty_test.rs`'s idea, but fed **the real bytes out of the real
binary** rather than a hand-assembled probe: write them into an `Engine`, `emu_start(…, 1)`,
and classify the outcome. Each distinct `Code` is probed once, in a worker thread with a
5-second timeout (so a hang is data, not a wedged run).

The one refinement that mattered: a bare `_ => true` on "not the fall-through arm" is
**wrong**, because remu64 has a second refusal shape. Four outcomes are distinguished:

| outcome | meaning | counts as covered? |
| --- | --- | --- |
| `Ran` / handler error (fault, bad operand) | a handler ran | **yes** |
| `UnsupportedInstruction` == bare `{mnemonic:?}` | the single fall-through arm — **no arm** | no |
| `UnsupportedInstruction` with a message | a **guard** refused (EVEX opmask/ZMM/broadcast, MMX) | no |
| `InvalidInstruction` / `InvalidOpcode` | remu64's decoder refused the bytes | no |

That split is why this report gives two different coverage figures. It also means the
plan's own word — *"dispatches"* — is the weaker of the two questions.

`UD0/UD1/UD2` are **excluded from the denominator entirely**: real silicon raises #UD on
them too, so remu64 refusing them is correct, not a gap. This is not cosmetic — Rust emits
`ud2` for every `unreachable`, and 104,448 of them were swamping the result (they alone
made `rdex.exe` look 25.8% broken).

### Limits, stated plainly

* **Static, not dynamic.** A `vfmadd231ps` in one cold `pow()` path counts the same as one
  in a hot loop. For *"does it halt"* that is the correct weighting, and halting is the
  question the plan asks. For "how fast" it is the wrong weighting entirely.
* **Data-in-code survives even the `.pdata` sweep**, at a measured 0.35% of the x64 misses
  (§3.1). It dominates the 32-bit numbers (77% of the misses, §3.3).
* **Reachability is not modelled.** A function containing a missing instruction only halts
  if control reaches it.
* **One machine's Windows build.** Win11 26200, plus an NVIDIA driver stack that puts
  AVX-512 and FMA into `System32`.

### Confidence

| number | confidence |
| --- | --- |
| x64 instruction/function coverage (§2) | **solid** — function-scoped, garbage measured at 0.35% |
| the ranked x64 gap list, especially by **breadth** (§3.2) | **solid** |
| EVEX/FMA presence and location (§4, §5) | **solid** for x64; the *absence* claim for 32-bit is solid, see §4.2 |
| 32-bit coverage % (§3.3) | **indicative only** — linear sweep, 77% of misses are garbage. Now measured rather than classified: **99.3% of the ranked tail's sites are data** (§3.3a), which also makes the MMX row of §3.3 wrong |
| anything about hot paths or performance | **not measured** |

---

## 2. Headline: what fraction of real shipped code does remu64 cover?

> **Superseded as a current figure, kept as the starting point (noted 2026-09-05).** Everything
> in this section is the tree of 2026-09-02, before P1.1, P1.2, P1.3, P1.7, P1.8, P1.9 and
> P1.10. The same measurement is now a checked-in command — `cargo xtask coverage`, built by M3 —
> and re-run on 2026-09-05 it answers: x64 **99.8415%** of 66,400,365 instructions execute and
> **85.6275%** of distinct encodings (1269/1482), with **295 of 826,553** functions containing a
> halt and **24 of 58** binaries clean; x86 **99.8338%** of 32,278,742 and **85.2740%**
> (996/1168). The progression between the two is tabulated in
> `docs/plans/production.md` ("Where the tail stands now"). Nothing below is edited to match —
> this is a record of what was measured on the day, and the method is the reusable part.
>
> Two denominators also became easy to confuse after this document was written, so read the
> percentages here as **shipped-binary encodings**. The *other* number the tree quotes — how many
> of the encodings remu64 claims have an oracle case behind them — comes from
> `cargo test -p remu64 --test differential census` and is a different question over a different
> set.

### 64-bit — 66,784,910 instructions, function-scoped, UD* excluded

```
reach a dispatch arm   66,752,559   99.9516 %     <- the plan's wording, "dispatches"
actually EXECUTE       66,656,862   99.8083 %     <- the guest does not halt
do not execute            128,048    0.1917 %
```

**By distinct encoding:** 1,484 `Code` values seen, **313 do not execute** (78.9% covered).
**By distinct mnemonic:** 754 seen, **163 have no form that executes** (78.4% covered).

**By function — the number that matters for "will it run":**

```
830,824 functions with unwind data
    910 contain at least one instruction remu64 will not execute   =  0.110 %
```

Worst offenders: `bcryptprimitives.dll` 3.00%, `ucrtbase.dll` 2.05%, `HrtfDspCpu.dll`
0.94%, `ThreatAssessment.dll` 0.88%, `smartscreen.dll` 0.77%, `windowscodecs.dll` 0.74%,
`ntdll.dll` 0.48%, `onnxruntime.dll` 0.40%. **15 of the 59 binaries are at 0.000%.**

Robustness, worth recording: **zero panics and zero hangs** across 2,655 distinct real
encodings executed (1,484 at 64-bit + 1,171 at 32-bit).

### 32-bit — 32,278,742 instructions, linear sweep

```
reach a dispatch arm   32,222,237   99.8249 %
actually EXECUTE       32,206,221   99.7753 %
do not execute             72,521    0.2247 %   <- 77% of this is decode garbage, see §3.3
```

---

## 3. What actually matters: the ranked gaps

### 3.1 x64, by static frequency (top of the list)

```
  count  files  category        Code                                  feature
  15280      4  guard-refused   EVEX_Vpclmulqdq_zmm_zmm_zmmm512_imm8  AVX512F,VPCLMULQDQ
  12672      1  guard-refused   EVEX_Vaesenc_zmm_zmm_zmmm512          AVX512F,VAES
  10032      1  guard-refused   EVEX_Vpxorq_zmm_k1z_zmm_zmmm512b64    AVX512F
   6864      1  guard-refused   EVEX_Vbroadcastf64x2_zmm_k1z_m128     AVX512DQ
   5158      1  guard-refused   EVEX_Vpternlogq_zmm…                  AVX512F
   4515      1  guard-refused   EVEX_Vfmadd231ps_zmm…_er              AVX512F
   2731      6  no-arm          VEX_Vpclmulqdq_xmm_xmm_xmmm128_imm8   PCLMULQDQ,AVX
   2176      1  no-arm          EVEX_Vextracti32x4_xmmm128_k1z_ymm_imm8
   1453      3  no-arm          Adcx_r64_rm64                         ADX
   1406      1  no-arm          VEX_Vfmadd231ps_ymm_ymm_ymmm256       FMA
   1369      3  no-arm          Adox_r64_rm64                         ADX
   1094      3  no-arm          Aesenc_xmm_xmmm128                    AES
    838     12  no-arm          VEX_Vmovd_xmm_rm32                    AVX
    785     13  no-arm          Pslldq_xmm_imm8                       SSE2
    554      8  no-arm          VEX_Vfmadd213sd_xmm_xmm_xmmm64        FMA
```

Aggregate of the 128,048 non-executing x64 instructions:

| bucket | count | share of all misses |
| --- | ---: | ---: |
| EVEX (all forms) | 108,192 | 84.5% |
| AES / PCLMULQDQ / SHA (legacy+VEX+EVEX) | 42,305 | 33.0% (overlaps EVEX) |
| FMA (VEX only) | 3,127 | 2.4% |
| ring-0 / data-in-code signature (`HLT`, `INT1`, `LLDT`, `STR`, …) | 442 | 0.35% |
| x87 integer family | 180 | 0.14% |
| MMX | 10 | 0.01% |

The long tail the goal predicted is real: of 313 missing encodings, 187 occur fewer than
100 times, and 62 occur fewer than 10 times.

### 3.2 x64, by **breadth** — the better ranking

Raw counts are dominated by a handful of crypto/ML kernels. "How many of the 59 binaries
contain it" is the number that predicts *"will an arbitrary program hit it"*:

```
files  count  Code                                    note
   18    162  Hlt                    ) ring-0 — data inside a .pdata function extent,
   18     64  Int1                   ) not real code. The measurement's own noise floor.
   16     86  Enterq_imm16_imm8      ) (guard-refused; also mostly garbage)
   13    785  Pslldq_xmm_imm8         *** real, ubiquitous, SSE2. P1.8's flagship singleton.
   12    838  VEX_Vmovd_xmm_rm32      *** the scalar<->vector boundary
   10    398  VEX_Vmovq_rm64_xmm      ***
   10    230  VEX_Vmovq_xmm_rm64      ***
    9    199  VEX_Vmovd_rm32_xmm      ***
    8    554  VEX_Vfmadd213sd         *** scalar FMA — ucrtbase + every Rust binary
    8    390  Pclmulqdq_xmm_xmmm128_imm8
    8    216  VEX_Vfmadd231sd
    8     49  VEX_Vfmsub213sd
    7      9  Fisttp_m32int           P1.3 leftover
    6   2731  VEX_Vpclmulqdq_xmm
    6    421  VEX_Vpinsrd
    5    352  Sha256rnds2 (+ the rest of SHA in 4-5 files each)
    5    294  VEX_Kmovw_kr_r32
```

**The single most broadly-present real gap in 64-bit Windows code is `PSLLDQ`** —
13 of 59 binaries, 785 sites, an SSE2 instruction whose sibling `PSRLDQ` dispatches two
lines away. Then the four `VMOVD`/`VMOVQ` GPR↔XMM forms (9-12 binaries each), then scalar
FMA (8 binaries). All of these are P1.8 items.

### 3.3 32-bit — and why its number is soft

Top of the 32-bit missing list by breadth (of 43 binaries):

```
files  count  Code                    verdict
   41  24210  Bound_r32_m3232         GARBAGE (0x62 in data; EVEX escape in 64-bit)
   41   6056  Les_r32_m1632           GARBAGE (0xC4 = VEX escape in 64-bit)
   40   9384  Enterd_imm16_imm8       GARBAGE
   40   5827  Lds_r32_m1632           GARBAGE (0xC5)
   40   4929  Hlt                     GARBAGE (ring 0)
   40   3845  Int1                    GARBAGE
   38    710  Fiadd_m32int            *** REAL — x87 integer arithmetic
   35    874  Fiadd_m16int            ***
   32    596  Fisttp_m32int           ***
   31   1402  Ficom_m16int            ***
   30    420  Fimul_m32int            ***
   29    269  Frstor_m108byte         *** REAL — P1.3 leftover
   26    217  Fldenv_m28byte          ***
   24    151  Fbstp_m80bcd            ***
   23    145  Fbld_m80bcd             ***
   -    1441  Movq_mm_mmm64           *** REAL — MMX, guard-refused (deliberate)
                                        ^^^^ WITHDRAWN 2026-09-05, see §3.3a
```

**The `*** REAL — MMX` marking on the last row is withdrawn.** Strikethrough does not render
inside a fence, so it is annotated in place instead: §3.3a measures the MMX sites and **one** of
6,856 survives an export-anchored decode. The row is left visible because it is what this pass
concluded; it is not what the sample says.

Removing every ring-0 / known-garbage-signature mnemonic:

```
missing 72,521  ->  ring0/garbage 55,851 (77%)  ->  residual 16,670  = 0.052 % of the sample
of the residual:   x87 integer/env/BCD  8,369      MMX  6,373      everything else ~1,900
```

So ~~**32-bit's real gap is x87 and MMX, and nothing else of consequence.**~~ **the MMX half of
that is measured false in §3.3a; 32-bit's real gap is x87.** The x87 integer
family (`FIADD/FIMUL/FICOM/FICOMP/FIDIV/FISUB/FISUBR/FISTTP`) appears in **28-38 of 43**
SysWOW64 binaries; `FLDENV`/`FNSAVE`/`FRSTOR` in 26-29; `FBLD`/`FBSTP` in 23-24. That is
*exactly* the 33-encoding leftover list P1.3 named and deferred. ~~MMX is present in the
media DLLs and is honestly guard-refused today.~~ **MMX is guard-refused today, but it is not
"present": one anchored site in the whole sample (§3.3a, plan item P1.13).**

Caveat kept honest: the 0.052% figure is an estimate obtained by *classifying* misses, not
by a clean sweep. The x64 sample is the one to quote.

### 3.3a — the same question, measured instead of classified (2026-09-05, plan item X3)

**Everything in §3.3 above that says GARBAGE is now measured, and one line that says REAL is
measured false.** The "verdict" column above was a judgement from the opcode's signature; X3
replaced it with an experiment.

The experiment. Each 32-bit image was re-swept by **recursive descent from its export directory
and its entry point** — every seed a symbol the linker published, nothing assumed — and every site
the linear sweep reports was classified against what that anchored decode found at the same byte:
`START` (same instruction there), `DIFFERENT`, `INTERIOR` (inside another anchored instruction), or
`UNREACHED`.

The baseline, which every row below must be read against, is that an exports-only anchor has low
recall: most functions in a DLL are reached only through vtables and indirect calls.

```
all instructions, linear 32-bit sweep : 32,278,799
  also anchored instruction starts    :  7,529,689   23.33%   <- the baseline
the 172 rows of the ranked tail       :     53,642 sites
  anchored                            :        390    0.73%
  after excluding instructions that begin inside a relocated dword : 243   0.45%
```

**The tail is over-counted ~32x.** Row by row, for the rows §3.3 ranked by:

```
Bound_r32_m3232   24,210 sites / 41 files ->   253 anchored /  9 files
Les_r32_m1632      6,056 / 41            ->    11 /  4
Lds_r32_m1632      5,827 / 40            ->    28 /  3
Hlt                4,929 / 40            ->     6 /  6
Int1               3,845 / 40            ->     8 /  4
Lldt/Ltr/Clts/Wbinvd/Invd/Wrmsr/Getsecd/Sysretd   584 total   ->  0
  (200 / 156 / 63 / 48 / 29 / 10 / 19 / 59)
Lar/Lsl/Verr/Verw/Str (plan item X2)              605 total   ->  1
```

And the surviving `BOUND`/`LES`/`LDS` residue is not code either: every one of the 294 sits in a
table of little-endian absolute code addresses, reached because recursive descent falls through
past a call to a non-returning function into the jump table that follows it.

**The mechanism is not what §4.2 and the plan both guessed.** It is not the decoder losing
synchronisation and reading VEX-prefixed code as `LES`/`LDS`: a correctly-positioned `C4`/`C5` VEX
prefix always has `mod == 11` in the byte after it and therefore *never* decodes as `LES`/`LDS`; and
starting the sweep at +0/+1/+2/+3 changes the totals by 83 instructions in 32.5 M (x86 re-
synchronises within a few bytes), while the anchored and linear decodes disagree about an
instruction boundary 235 times in 32.3 M. The mechanism is that **a 32-bit MSVC image keeps switch
jump tables, literal pools and shared data blobs inside `.text`**. An absolute code address in an
image based at `0x10000000` is stored as e.g. `46 79 62 10`, so a sweep landing on the `62` reads
`bound edx, [eax]` and does it again four bytes later. `62`/`C4`/`C5` are `BOUND`/`LES`/`LDS`, so
those counts measure how much table data points at pages `0x1062xxxx`/`0x10C4xxxx`/`0x10C5xxxx` —
which is exactly the same finding §4.2 already made for the phantom EVEX rows, generalised.

**The correction: `Movq_mm_mmm64` and the MMX family are marked "*** REAL" above and are not.**
Re-taken, the 43-binary sample holds **6,856** MMX sites by linear sweep (the 6,373 quoted above is
a residual after a different subtraction), of which **one** survives anchoring against a baseline
predicting ~1,600. Where they are:

* **6,243 of 6,856 (91%) are in `WindowsCodecs.dll`**, and inside it they occupy **28 of 447 pages
  of `.text`**, in a run around RVA `0x4b000`–`0x62000` where **20-61% of every decode on the page
  is MMX**. Real code does not reach 61% MMX density; a data blob linked into `.text` does.
* Sampled sites elsewhere are visibly data: `WindowsCodecs +0x11a0f` "FEMMS" sits inside an
  ascending table of dwords; `advapi32 +0x99c7` "PSUBUSB" is adjacent to UTF-16 `p.e.r.f`; and
  `DWrite.dll +0x2660a` and `D3DCompiler_47.dll +0x2ddfa` have byte-identical 40-byte
  neighbourhoods — the same blob linked into two DLLs.

So the sentence "32-bit's real gap is x87 and MMX" should read **x87, and nothing else of
consequence**. The x87 half is unaffected: those are `D8`-`DF` opcodes in 23-38 of 43 files and
they were never in question here. Plan item P1.13 was decided on this measurement — document, do
not implement — and the limitation now lives in `remu64/src/lib.rs` where a user of the crate meets
it.

The discount itself is now printed by `cargo xtask coverage` above any linearly-swept tail, and
argued in `remu64-coverage/src/main.rs`'s "How much noise, measured", so it cannot be lost the next
time somebody ranks work by that table.

---

## 4. Does AVX-512 (EVEX) actually appear in shipped Windows binaries?

### 4.1 x64 — **yes, and not only in exotica**

Census over all 3,525 PE files in `System32`: **41 files contain EVEX**, 238 distinct EVEX
`Code`s.

```
93,469  smartscreen.dll          16,989  onnxruntime.dll        5,861  WinCsFlags.exe
 1,312  ThreatAssessment.dll        288  ttdrecordcpu.dll         118  conhost.exe
    93  WindowsCodecs.dll            92  rdpsharercom.dll          67  vcruntime140.dll
    56  vulkaninfo.exe               47  ntdll.dll, mshtml.dll, wininet.dll, webio.dll,
                                         dui70.dll, Windows.Data.Pdf.dll, tellib.dll, …
```

The 47-instruction cluster that recurs across a dozen unrelated DLLs is a shared inlined
routine, and in `ntdll.dll` it sits **inside `.pdata` function extents** — it survives the
function-scoped sweep, so it is code, not data. **EVEX has reached `ntdll.dll`.** The heavy
users are an AVX-512 VAES/VPCLMULQDQ crypto kernel (`smartscreen`) and an ML runtime
(`onnxruntime`, which also carries `VPDPBUSDS` / AVX512-VNNI and `VPMADD52*` / AVX512-IFMA).

In the deep sample: **115,591 EVEX instructions** (0.17% of all instructions), 168 distinct
encodings.

**Which of them reach a handler today? Exactly two, and both are `VPXORQ`:**

```
4,028  EVEX_Vpxorq_xmm_k1z_xmm_xmmm128b64   executes
2,416  EVEX_Vpxorq_ymm_k1z_ymm_ymmm256b64   executes
      … all 166 other EVEX encodings: refused (guard) or no arm
```

`VPXORQ` is the one AVX-512 op remu64 genuinely models, opmask included. **So after P1.6,
the measured silent-wrong-answer exposure to EVEX in real shipped x64 code is zero.**
That is the whole justification for P1.6 and it is now discharged — the remaining EVEX
question is a *capability* question, not a *correctness* one.

### 4.2 32-bit — **no**

The census reports "EVEX" in 377 SysWOW64 files, and it is an artefact. The tell: ~350
files each contribute exactly one of a fixed set — `Vcvttpd2qq`, `Vcvtuqq2pd`, `Vcvtqq2pd`,
`Vcvttps2qq`, `Vcvttss2usi` … each at 345-357 occurrences across the whole directory. That
is one shared data blob (0x62 = `BOUND` in 32-bit code, and `BOUND` itself shows 24,210
false hits in the deep sample) misread by the linear sweep. The only 32-bit files with
plausibly-real EVEX are `ttdrecordcpu.dll` and `vulkaninfo.exe` — a time-travel-debugging
CPU model and a Vulkan capability dumper, both of which *embed instruction encodings as
data* by their nature.

**Verdict: 32-bit Windows ships no AVX-512. Phase 3 needs none of it.**

---

## 5. Does FMA actually appear? Is it "the single largest thing"?

**It appears — and the plan's claim that it is the largest gap is wrong on this evidence.**

`System32` census: **59 of 3,525 files** contain FMA, 60 distinct FMA `Code`s.

```
7,298  onnxruntime.dll     771  ucrtbased.dll      545  ucrtbase_enclave.dll
  406  ucrtbase.dll        177  msvcr120_clr0400   128  HrtfDspCpu.dll (audio DSP)
  118  nvidia-pcc.exe       62  DMRCDecoder.dll     …then a long tail of 9-per-file
```

Rust's own binaries carry it too: `rustc_driver.dll` 266, `rust-analyzer.exe` 155,
`cargo.exe` 26. `SysWOW64`: 14 files, 29 encodings, ~50 instructions total — trace amounts.

In the deep x64 sample: **8,315 FMA instructions, 23 distinct encodings** — of the family's
96. Ranked:

```
4515  EVEX_Vfmadd231ps_zmm…_er   (onnxruntime only)
1406  VEX_Vfmadd231ps_ymm         554  VEX_Vfmadd213sd_xmm  (8 binaries)
 495  EVEX_Vfmadd231pd_zmm…_er    315  VEX_Vfmadd231pd_ymm
 284  VEX_Vfmadd213ps_ymm         216  VEX_Vfmadd231sd_xmm  (8 binaries)
 112  EVEX_Vfmadd213ps_zmm         105  VEX_Vfmadd213pd_ymm
  68  VEX_Vfnmadd231sd    66 EVEX_Vfmadd213pd_zmm    49 VEX_Vfmsub213sd
  31  VEX_Vfmadd213ss     28 VEX_Vfnmadd213sd        18 VEX_Vfmsub213ss
  14  VEX_Vfmadd231ss     13 VEX_Vfnmadd132sd        … 
```

Three facts follow:

1. **FMA is 2.4% of the x64 gap, against EVEX's 84.5%.** By instruction count it is not
   the largest thing; it is the fifth.
2. **By breadth it is genuinely top-tier**: the scalar `sd` forms are in 8 of 59 binaries —
   more than any EVEX form and behind only `PSLLDQ` and `VMOVD/VMOVQ`. Every Rust binary
   and `ucrtbase` has them, and `ucrtbase` is on the path of anything that calls `pow`.
3. **Only ~16 of the 96 encodings appear at all.** `VFMADDSUB`/`VFMSUBADD` appear **zero**
   times in 345M instructions of System32 (and twice, as 32-bit exotica, in SysWOW64).
   Implementing all 96 is defensible for symmetry; *gating* all 96 against the oracle is
   where the cost is, and the head is 16.

---

## 6. The `mul_add` question — measured, on this host

`fmacheck` says:

```
f64: 0.1.mul_add(0.2, -(0.1*0.2)) = -1.665e-18     (nonzero  => FUSED)
f32: 0.1.mul_add(0.2, -(0.1*0.2)) = -8.196e-10     (nonzero  => FUSED)

2,000,000 random raw bit-pattern triples (NaN/inf/subnormal included):
   f64 mul_add vs _mm_fmadd_sd : 1 bit difference
   f32 mul_add vs _mm_fmadd_ss : 1 bit difference
2,000,000 finite-only triples  : 0 bit differences
MXCSR.RC = nearest / down / up / zero, 200,000 finite each : 0 bit differences
```

**Findings**

1. **`mul_add` is fused on `x86_64-pc-windows-msvc`.** It is *not* inlined to `VFMADD`
   (disassembling `fmacheck.exe` with the same tool finds exactly the two `vfmadd` from my
   own `_mm_fmadd_*` intrinsics and none from `mul_add`), so it is a **call into the UCRT's
   `fma`/`fmaf`** — which is C99-correctly-rounded, and which on this machine evidently
   dispatches to hardware FMA3, because it tracks MXCSR.RC exactly.
2. **The one divergence is NaN payload propagation.** `a=7ff72c059bc85b96` (a *signalling*
   NaN), `b` a QNaN: hardware returns quieted `a`, `mul_add` returns `b`. One case in 2M
   raw patterns, zero in 2M finite ones.
3. **`mul_add` follows MXCSR.RC — which makes it the wrong primitive for remu64.** remu64's
   float arithmetic already "inherits the *host process's* rounding mode rather than the
   emulated MXCSR" (`differential/main.rs` says so). An FMA handler written as
   `a.mul_add(b, c)` would therefore compute under the **host's** RC, not the guest's, and
   `forbid(unsafe_code)` means remu64 cannot set the host's MXCSR.

**What follows for gating the FMA encodings**

* Use `mul_add` for the **round-to-nearest** case only. It is exactly right there, and the
  oracle will confirm it bit-for-bit.
* For the other three RC modes, do what 1A.3 did for narrowing: get the exact product plus
  its residual (`p = a*b; e = a.mul_add(b, -p)` — exact *because* `mul_add` is fused),
  two-sum with `c`, then round the double-double per the guest's `RoundingMode`. Safe Rust,
  no `unsafe`, no host-MXCSR dependency.
* **Gate the FMA oracle cases under all four MXCSR modes from day one.** P1.4's lesson was
  that the missing thing was the gate, not the code; the same trap is set here, and it is
  set *harder* because the naive implementation passes the default-rounding case perfectly.
* **Exclude signalling-NaN inputs from FMA oracle cases, or compare NaNs by class rather
  than by payload**, and say so inline. Otherwise the suite has a ~1-in-2,000,000 flake
  whose cause is the UCRT, not remu64.
* Do not assume this transfers: on a host without FMA3 the UCRT takes a software path that
  may not honour RC at all. The conclusion "`mul_add` is fused" is portable (it is a
  language guarantee); "`mul_add` follows MXCSR" is a property of *this* machine and must
  not be relied on.

---

## 7. A definition of "complete" that can be checked mechanically

Replace the slogan with this, in `docs/plans/production.md`:

> **`remu64`'s 64-bit ISA is complete when, for every `iced_x86::Code` in the *claimed
> set*, the engine's classification of that encoding matches a checked-in expectation
> file, and every encoding classified `Executes` is covered by a differential-oracle case
> or by a named, in-tree exemption.**
>
> The classification has exactly four values, produced by *executing* the encoding, never
> by reading `engine.rs`:
> `Executes` · `RefusedByGuard(reason)` · `NoArm` · `DecoderRejects`.
>
> The **claimed set** is every `Code` that is (a) legal in 64-bit mode, (b) legal at CPL 3,
> and (c) in a CPUID feature family remu64 advertises **or** in the baseline
> (x87/SSE/SSE2/legacy integer).
>
> The gate fails when the actual classification differs from the file in *either*
> direction. A newly-implemented instruction fails it until the file is updated in the same
> commit — which is the point, and is how `cpuid_honesty_test.rs`'s
> `DELIBERATELY_CLEARED` already works.

**What it excludes, and why each exclusion is defensible**

| excluded | why |
| --- | --- |
| **Ring-0 instructions** (`HLT`, `LGDT`, `LLDT`, `LTR`, `INVD`, `WBINVD`, `WRMSR`, `SWAPGS`, …) | a user-mode emulator never executes them; measured presence in real user-mode code is 442 sites and every one is data-in-code |
| **Instructions illegal in 64-bit mode** | out of scope by mode, and Mode32 gets its own expectation file |
| **AMD exotica: XOP, 3DNow!, TBM, SSE4a, `MONITORX`/`MWAITX`** | 176 XOP + ~250 3DNow! sites in 100M instructions, all inside instruction-*tables* (`ttdrecordcpu.dll`). Classify as `NoArm`, expected |
| **AMX (`TILELOADD`, `TDPBUSD`)** | 186 sites, all in one Intel-driver blob; needs a whole tile register file |
| **`UD0/UD1/UD2`** | `DecoderRejects` is the *architecturally correct* answer |
| **MMX** | `RefusedByGuard`, CPUID bit deliberately clear — expected, and the guard is what makes it honest |
| **EVEX beyond what is modelled** | `RefusedByGuard` is a *passing* state, not a gap. This is the crucial one: it lets "refuse honestly" be a completed answer instead of a permanent TODO |

**Why not "all 2,085 dispatch":** because `RefusedByGuard` is the right answer for MMX,
for EVEX broadcast, and for anything remu64 chooses not to model — and "dispatches" cannot
tell that apart from a wrong answer. The four-way classification can, and it converts the
plan's binary into something a project can actually finish.

**Second, independent criterion, and the one to put in the README:**

> On a stated corpus of real binaries, ≥ *N*% of `.pdata` functions contain no instruction
> that remu64 refuses.

~~Today that is **99.890%** (910 of 830,824).~~ **This recommendation was taken, and the number
has moved as predicted: re-run 2026-09-05 it is 99.964% — 295 halting functions of 826,553.**
The corpus list is in-tree (`remu64-coverage/samples/`), the measurement is
`cargo xtask coverage`, and a sample path that does not exist on the host is a failure rather
than a skip. It is a single number, it moves when work lands, it cannot be gamed by implementing
rare instructions, and re-running it costs minutes. Take it from the command, not from here.

---

## 8. The half-present-mnemonic check — and why the plan's version cannot work

P1.8 proposes: *"every mnemonic with a dispatch arm must dispatch in all of its `Code`
forms."* **Measured: that check does not catch either example that motivated it.**

```
660f3a61c100    Pcmpestri_xmm_xmmm128_imm8   / Mnemonic::Pcmpestri     -> Ran
66480f3a61c100  Pcmpestri64_xmm_xmmm128_imm8 / Mnemonic::Pcmpestri64   -> FallThrough
0fae28          Xrstor_mem                   / Mnemonic::Xrstor        -> FallThrough
480fae28        Xrstor64_mem                 / Mnemonic::Xrstor64      -> Ran
```

iced gives the REX.W forms their **own `Mnemonic`**, so "same mnemonic, all Codes" never
compares them. A mnemonic-keyed check is blind to exactly the class it was invented for.

It is also weaker than needed elsewhere: in the whole 66.8M-instruction x64 sample, **every
half-present mnemonic is a deliberate guard refusal** (MMX `Movq_mm_mmm64` beside XMM
`Movq`; EVEX ZMM forms beside VEX forms) and **not one is a fall-through**. A
mnemonic-keyed check would fire on all of those and need an allowlist for every one — the
staleness hazard the brief warns about.

**Build the `Code`-keyed expectation file instead** (§7). It has no allowlist at all,
because the guard reason *is* the expectation:

* `remu64/tests/isa_surface.rs` — enumerate `Code::values()`, filter to the claimed set,
  build a generic encoding from `OpCodeInfo` (P1.5's probe, promoted from a one-off), and
  execute each.
* `remu64/tests/isa_surface.expected` — one sorted line per `Code`:
  `Code Classification [reason]`. ~2,100 lines, generated, reviewed as a diff.
* Failure message names the delta in both directions and prints the exact line to paste.
* Cost: one 2,100-entry execution sweep. The 2,655-encoding sweep here took **under 30
  seconds**, so this is not a gate-time problem.
* Staleness: structurally impossible in the "gap silently reappears" direction, since the
  file is compared to *measured* behaviour every run. The one real cost is churn — every
  ISA commit touches it — which is the same trade `DELIBERATELY_CLEARED` already makes and
  is a feature: the diff shows precisely which encodings a commit changed.

`PCMPESTRI` vs `PCMPESTRI64`, `XRSTOR` vs `XRSTOR64`, `PSLLDQ` vs `PSRLDQ`, `VANDNPS` vs
`VANDPS` — all four are one line each in that file, and all four are impossible to
reintroduce silently.

---

## 9. Recommended order — and where it disagrees with the plan

### P1.6 EVEX — **done (`a7ebfff`); close the checkbox and adjust the claim**

The guard is per-feature (opmask / ZMM / broadcast / embedded
rounding), with `VPXORQ` still executing. Measured consequence: of 115,591 EVEX
instructions in 66.8M of real code, **6,444 execute and all of them are `VPXORQ`**, the one
op whose mask remu64 models. The exposure P1.6 existed to remove is gone.

What the plan should say next, on this evidence: **AVX-512 is a "refuse honestly" feature,
not a "must implement" one** — except that the refusal is now doing real work
(108,192 instructions in the sample), so it should be *reported* rather than silent.
`onnxruntime.dll` and `smartscreen.dll` are unrunnable, and that is the correct answer.

### Then, in this order:

**1. P1.8's singletons — promoted above everything else.** By breadth they are the top of
the list, and they are the cheapest work in the plan:
`PSLLDQ` (13/59 binaries) · `VMOVD`/`VMOVQ` GPR↔XMM, all four forms (9-12/59) ·
`VPINSRD`/`VPINSRB`/`VPEXTRQ` (4-6/59) · `VANDNPS`/`VANDNPD` · the legacy saturating
`PADDS*`/`PSUBUS*` family · `PCMPESTRI64`/`PCMPESTRM64` · `XRSTOR`/`XSAVE`/`XSETBV`.
Each is a handler that already exists in a sibling form. **This is where "runs real code"
actually comes from.**

**2. FMA — but the 16 encodings that exist, gated under all four rounding modes.**
Breadth 8/59 and it includes `ucrtbase` and every Rust binary. Do `132/213/231 × ps/pd
(xmm+ymm) × ss/sd` for `VFMADD`/`VFMSUB`/`VFNMADD`/`VFNMSUB` first; `VFMADDSUB`/`VFMSUBADD`
occur **zero times in 345M instructions** and can follow for symmetry. §6 has the
implementation and gating constraints.

**3. AES-NI / PCLMULQDQ / SHA — new, and ahead of where the plan puts them.**
Not in the plan's ordered list at all (P1.8 mentions AES/PCLMUL as "honest rather than
broken" because CPUID is clear). But `PCLMULQDQ` is in 8/59 binaries, its VEX form in 6/59,
`AESENC` in 3/59, SHA in 4-5/59, and together they are **42,305 of the 128,048 x64 misses
(33%)**. `bcryptprimitives.dll` — the top-halting binary at 3.0% of functions — is
*entirely* this. Anything touching TLS, BitLocker or Authenticode halts here. Honest is not
the same as sufficient; CPUID being clear does not help a program that calls
`BCryptEncrypt`.

**4. `ADCX`/`ADOX`** — 2,823 sites in 3 binaries, but those binaries are
`bcryptprimitives`/`ncrypt`: it is the bignum path of every RSA/ECC operation. Two
instructions, one flag each; a couple of hours.

**5. P1.3's x87 leftovers — the top blocker for Phase 3, and currently unscheduled.**
`FIADD`/`FIMUL`/`FICOM`/`FICOMP`/`FIDIV`/`FISUB`/`FISUBR`/`FISTTP` in **28-38 of 43**
SysWOW64 binaries; `FLDENV`/`FNSAVE`/`FRSTOR` in 26-29; `FBLD`/`FBSTP` in 23-24. 32-bit
Windows code uses x87 the way 64-bit code uses SSE. P1.3 says "none blocks Stage 6.5" —
true then, and false for Phase 3. **Move this to immediately before Phase 3**, and note
that it is also worth ~180 sites in 64-bit code.

**6. MMX — decide in writing, like Mode16.** ~~6,373 sites across the 32-bit media DLLs, all
honestly guard-refused today. Either add the eight MM registers (they alias the x87 stack,
which exists) or state in `README.md` that 32-bit multimedia code is out of scope. Do not
leave it implicit.~~ **Decided 2026-09-05 (P1.13): document.** The premise of this item was
that the sites are real, and §3.3a measures them: 6,856 by linear sweep, **one** under an
export-anchored decode, 91% of them one data blob inside `WindowsCodecs.dll` at up to 61%
MMX-per-page density. The refusal stays, and the limitation is now stated in
`remu64/src/lib.rs` — where a user of the crate meets it — rather than only in a README.

**7. `KMOVW`/`KMOVB`/`KMOVQ` (5 binaries)** — mask-register moves appear in code that is
otherwise plain AVX2, because compilers use `k` registers for `VPCMP` results. Cheap, and a
prerequisite for any future EVEX modelling.

**Not worth doing, on this evidence:** XOP (176 sites, all in an instruction table), AMX
(140, one driver), 3DNow! (1 site in x64, ~250 in x86 media DLLs, all tables), `MONITORX`/`MWAITX` (30), `RDPID`/`RDPMC`/`CLWB`
(single digits). Put them in the expectation file as `NoArm`, expected, and move on.

---

## 10. What "proven against the host CPU" cannot cover — and what stands in

| cannot be oracled | why | what stands in |
| --- | --- | --- |
| **Faulting instructions** (`DIV` by 0, `#UD`, `INTO` with OF, port I/O, `IRET`) | a fault inside the JIT stub kills the test process | already handled: `user_mode_fault_test.rs` + SDM-cited hand tests. Keep; name the limitation inline |
| **Privileged instructions** (`HLT`, `LGDT`, `WRMSR`, `SWAPGS`) | not executable at CPL 3 | **excluded from the claimed set** (§7). Not "untested" — *out of scope*, stated |
| **80-bit x87 memory formats, `FBLD`/`FBSTP`** | remu64's FPU stack is `f64`; the host's is 80-bit | SDM-cited hand tests, limitation noted — the existing `x87.rs` pattern |
| **MMX** | remu64 has no MM registers, so there is nothing to compare | the guard refusal *is* the specification; pin it with a test that asserts the refusal, not the result |
| **ZMM / 512-bit state** | `CpuState.ymm_regs` is `[[u128;2];32]` — 32 slots, 256 bits each. No upper 256 bits exist | the guard refusal, pinned by `evex_guard_test.rs` |
| **RIP-relative operands** | the instruction sits at a different address in each engine | unchanged limitation; documented in `oracle.rs` |
| **EVEX generally** | — | **this one is not true any more, see below** |

### The EVEX claim needs correcting on two counts

1. **The oracle *can* assemble EVEX.** `iced-x86` 1.21's `code_asm` has `set_k1()`,
   `rn_sae()`/`rd_sae()`/`ru_sae()`/`rz_sae()` and `AsmRegisterZmm`. Nothing about
   assembly blocks an EVEX oracle case.
2. **This host can execute it.** Measured with `is_x86_feature_detected!`:

```
avx512f true   avx512vl true   avx512bw true   avx512dq true
avx512vbmi true   avx512vnni true   vaes true   gfni true   sha true
```

The real blocker is narrower than "EVEX": the oracle's stub transfers **XMM/YMM, GPRs,
EFLAGS and MXCSR, but not `k0-k7`**. Adding eight `KMOVQ` pairs to the stub's load/store
sections would make **every EVEX.128/256 masked case oracle-able today**, with no ZMM
state and no change to `CpuState`. That is the honest scope of the AVX-512 oracle work,
and it is much smaller than the plan implies — worth writing down before someone reads
"EVEX cannot be assembled" and concludes the feature is unreachable.

Note also that this host being AVX-512-capable is itself a hazard the gate should name:
`REMU64_REQUIRE_AVX512F=1` exists, and if EVEX cases are ever added they will silently skip
on the next machine. That is exactly the failure mode `xtask gate`'s preflight was built
for.
