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
