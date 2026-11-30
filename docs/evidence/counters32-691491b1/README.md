# Does the failed JECXZ row indicate a wrong counter width?

On the recorded strict run at b2e25af2, counters32::the_jcxz_family_tests_ecx stopped during native setup for case jecxz, draw 4. The recorded fault address was **outside the guest sequence**. There was no native guest verdict to compare at that point. This investigation tests the instructions and observable branch effects independently; it does not mark the original runner healthy.

## What was wrong in the test

The stock fixture checked its opcode list and the conditional branch target, but not the input mask, comparison operands, marker register/values or the target of the unconditional jump. For example, directing that jump to the next instruction leaves the taken marker on *both* paths. Two engines could agree on this broken test. The verifier now checks the mask of ECX, CMP EAX,EBX when applicable, the two distinct EDI markers, and both actual branch targets. Neither the guest program generator, coverage limits nor emulator implementation changed.

Eight original case constructions still qualify. A fixed mutation regression alters 34 fixtures without executing them. Original: 30 incorrect fixtures accepted, four already rejected. Modified: all 34 rejected. Restoring the old verifier on a disposable copy again admitted 30; reapplying the patch admitted none. The original test name, its native requirement, and the failure policy were not changed. Source change: 691491b1.

## Independent instruction observation

Two original fixture programs were taken from the existing sequence builder and matched **byte for byte** to fixed instruction sequences in the executable .text section of a normal PE32 application. The native application only accepts a choice of the two predefined functions and an ECX value; input records never supply executable code. The two cases used their own ordinary seed-derived state streams, with 320 draws per case, including the RNG advances used for the stock scratch contents. Only the counter projection is compared: these programs do not use ESP or read the scratch page. This is **not** a comparison of the entire original CPU or scratch state.

For each row the model computes ECX &= 0x10001. JECXZ takes the branch only for ECX == 0; the address-size-prefixed JCXZ tests just CX. EDI identifies the arm (0x7a vs 0x4e). AND's defined CF/PF/ZF/SF/OF were compared, not its undefined AF. The two emulators were also required to reach the end of the 20/21-byte program. Native IP in a PE is not guest IP.

| Original case | ECX=0 | 1 | 0x10000 | 0x10001 | Matched |
|---|---:|---:|---:|---:|---:|
| JECXZ | 127 | 107 | 24 | 62 | 320/320 |
| JCXZ | 139 | 93 | 33 | 55 | 320/320 |

The mathematical model, current Remu64, a normal i686 MSVC process and the pinned Unicorn 2.1.4 Win64 library (32-bit guest) agreed on all **640 arithmetic/branch projections**. At zero-based draw 4 of jecxz, raw ECX was 17466498: AND left zero, the taken marker was 122, and the defined flags were 68. Forcing a taken native result on the first distinguishing full-width 0x10000 input was rejected at draw 52, even with a recomputed capture hash. None of these observations or timings was credited to the full native differential gate.

**Offline check:** run python -IB docs/evidence/counters32-691491b1/verify.py from the checkout root. This only reads the four compressed receipts. To independently rebuild the PE32 witness, compile native_fixed.rs.txt (saved as a .rs file) with rustc +stable --edition=2024 --target i686-pc-windows-msvc -C opt-level=2, and pass the decompressed inputs.txt.gz on stdin. observe.rs.txt is the test-only projection used in a disposable copy of counters32.rs with the exact filter counters32::observed_seeded_counter_projection. The live-peer acquisition script uses the project's already approved Unicorn backend and fixed literal bytes, not an input-supplied instruction stream.
