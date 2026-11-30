# Win32 register BMI: three independent references, no throughput measurement

On the engine in `7aac9095`, 13 fixed Mode32 forms × 320 draws matched arithmetic
executed by a separately compiled 32-bit Windows test. The software peer,
Unicorn 2.1.4 x64 configured in x86-32 / Haswell mode, matched 3,777 of the
4,160 observations. Its CPUID leaf 7 advertised BMI1 and BMI2. All test
instructions are fixed, register-only arithmetic.

| Form | Peer differences / 320 | Example (hex) |
|---|---:|---|
| BEXTR | 5 | Source FFFFFFFF, control 8000: hardware/Remu FFFFFFFF, peer 7FFFFFFF |
| BLSI | 320 | Source 41: both compute 1; hardware/Remu set CF, peer clears it |
| BZHI | 58 | Source FFFFFFFF, index FF: hardware/Remu FFFFFFFF with SF set, peer 7FFFFFFF with SF clear |
| Other ten forms | 0 / 3,200 combined | ANDN, BLSMSK, BLSR, MULX, PDEP, PEXT, RORX, SARX, SHLX, SHRX |

The comparator checks all eight integer registers, EIP, the flags defined for
that instruction and DF. Undefined arithmetic flags do **not** count as
differences. On the three divergent forms an independent integer formula agreed
with all 960 hardware/Remu rows. In a second peer check, each draw ran in a fresh
instance in reverse order; guest PUSHFD/POP EDI materialized the flags without
reading EFLAGS via the host API. The same counts recurred.
[Peer observations](peer.json) · [formula and guest-visible flags](crosscheck.json).

The native test uses the differential state generator, default seed, exact
per-form names and 320 draws, including 3,072 bytes of scratch drawn between
register states. Guest stack addresses are relocated; these register-only
instructions never use them. The native arithmetic functions measure
destinations and defined arithmetic flags. The test separately checks the other
guest GPRs, eight XMMs, DF, MXCSR, the fall-through address and unchanged scratch
against the inputs/contract; it does **not** claim a native full-context dump.
This is additional evidence, not a pass for the original mixed-mode runner,
the entire ISA or a speed comparison. Nothing in VectRE was changed.

## Replay

From the repository root in PowerShell, on BMI1/BMI2-capable hardware:

```powershell
$env:REMU64_REQUIRE_BMI1 = '1'
$env:REMU64_REQUIRE_BMI2 = '1'
$env:REMU64_PRINT_BMI32_ROWS = '1'
cargo +stable test --frozen -p remu64 --target i686-pc-windows-msvc --test x86_legacy_opcodes_test -- --exact bmi32::register_forms_match_win32_silicon --nocapture > bmi.rows
```

With the pinned Windows x64 Unicorn Python environment, either use that new
capture or replay the checked-in 117,462-byte archive:

```powershell
$e = 'docs/evidence/unicorn-2.1.4-win64/mode32-bmi'
python -B "$e/compare.py" "$e/rows.txt.gz" peer-local.json
python -B "$e/crosscheck.py" "$e/rows.txt.gz" formula-local.json
```

The comparator returns **1** on any actual difference, even a previously
observed one. Missing inputs, duplicate draws or a different native library
are not passes. The second report independently counts differences rather
than assuming the pinned peer has to disagree. The canonical 4,173 header/data
lines have SHA-256 `da961b1b1358faa7fdddaffd10c6a6285a32ce8c100ce0fe4134de63e23fe680`.

## Second seed and what the evidence qualifies

The historical archive above is schema 0. A schema 1 capture identifies the
requested seed and count. For seed `12345`, native arithmetic and Remu64 agreed
on all 4,160 draws. The same pinned Unicorn model agreed on 3,768. The 392
differences were BEXTR (3), BLSI (320) and BZHI (69); on all 960 inputs for
these three forms the integer formulas agreed with the hardware/Remu answers.
The fresh-instance, guest-visible flag check reproduced the same counts.
[Capture](seed-12345.rows.gz) · [Peer results](seed-12345-peer.json) ·
[Independent cross-check](seed-12345-formula.json). Neither seed was timed.

The producer uses the differential runner's seed parser and name mixer. Its
source-of-inputs check exercises the actual Mode32 BMI roster, original state
generator and selector tally, without executing an instruction on the host or
in an emulator. It verifies both seeds, including the scratch draws *between*
register states. The consumer checks a separate SHA-256 over the typed input
words (ID, draw, eight GPRs, incoming flags; unsigned little-endian u32),
not over expected outputs. Missing draws, missing selector classes, unsupported
forms, incomplete fields, unqualified seeds and stale or relabelled inputs are
not negative peer results: the comparator returns **2**, with an unqualified
report. Exit **1** is a completed comparison with differences. This validation
detects accidental substitution; a row file is not a signature of its producer.

| Field | What the fixed native test establishes |
|---|---|
| Arithmetic destination(s), defined arithmetic flags | Measured directly on the CPU and compared to Remu. MULX has two destinations. |
| DF | Schema 1 measures DF within the same fixed instruction block, restoring host flags before returning. Schema 0 only checked the guest against the input. |
| Other GPRs, 8 XMMs, MXCSR, 3 KiB scratch | Checked against the known input on the guest, **not** a native post-instruction snapshot of these fields. |
| R8–R15, XMM8–15 | In schema 1 the guest must leave these architecturally absent registers zero. There is no 32-bit hardware counterpart. |
| EIP | The single guest instruction must reach its expected fall-through address. |
| Full strict differential verdict | **Not supplied.** Neither seed replaces the original runner, its state capture or the strict gate. |

To reproduce using the commands above, set `$env:REMU64_DIFF_SEED = '12345'`
before generating the rows, use `--seed 12345` on both peer commands, and unset
the variable afterwards. The fixed capture profile requires exactly 320 draws
per form. Asking to capture on a machine without the required BMI features
fails rather than producing an empty success. To qualify the frozen input on
any host, without loading Unicorn:

```powershell
$e = 'docs/evidence/unicorn-2.1.4-win64/mode32-bmi'
python -B "$e/compare.py" "$e/seed-12345.rows.gz" contract.json --seed 12345 --contract-only --require-native DF
python -B "$e/test_contract.py" -v
cargo +stable test --frozen -p remu64 --test differential -- --exact bmi_forms::fixed_win32_capture_inputs_match_the_original_bmi_roster
```

## Native XMM and MXCSR observations (schema 2)

The fixed PE32 instruction now runs between two physical snapshots of XMM0–7
and MXCSR. The frame belongs to the test; guest addresses are not installed in
the hardware process. The test reads back its actual XMM inputs, compares the
CPU result to Remu, and restores the caller's flags and MXCSR within the same
assembly block. A separate non-default rounding/sticky case checks restoration.
All 13 original BMI roster entries require the mode check (mask `0xe040`) and
sticky check (`0x3f`); the data-only roster test calls the original sticky
predicate. This hardware fixture checks the full seeded word (`0x1f80` for
the differential draws), not just those masks.

Both original workloads passed: **8,320/8,320** native/Remu vector and MXCSR
comparisons. Under the pinned Unicorn Haswell profile there were **no vector
or MXCSR differences** on either seed. That is a tie on these fields, not
a speed result. Integer/flag totals remain 3,777/4,160 and 3,768/4,160 matches.
[Default-seed results](vectors-default-peer.json) · [Seed 12345 results](vectors-second-peer.json).

In each `BMI32V` record the first three words after form/draw are pre-native,
post-native and guest MXCSR. The next eight values are native pre-XMMs, then
eight pre/post XOR deltas and eight post/guest XOR deltas. All 16 deltas must
be zero; dropping a lane or substituting the wrong seeded vectors is rejected.
Schema 0/1 captures retain their old scope. The comparator still refuses any
claim that it physically observed all guest GPRs or scratch, and no archive is
a full strict-gate verdict.

```powershell
$e = 'docs/evidence/unicorn-2.1.4-win64/mode32-bmi'
python -B "$e/compare.py" "$e/vectors-12345.rows.gz" vectors.json --seed 12345 --require-native "8 XMMs" --require-native MXCSR
```

Expected exit: **1**, for the separately reported scalar differences. Comparing
vectors alone would miss those. To validate only the capture contract without
starting Unicorn, add `--contract-only` (expected exit **0**).
