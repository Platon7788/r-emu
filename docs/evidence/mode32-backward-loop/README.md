# Backward counter branches in Mode32, Windows x86-64 host

The forward fixtures in differential/counters32.rs cannot establish that a program revisits the correct target. These additional tests run six closed loops: LEA EAX,[EAX+1]; CMP EAX,EDX; LOOP, LOOPE, or LOOPNE back to LEA, with and without the address-size prefix. There are 59 finite input tuples (wrap, preservation of the upper half of ECX for CX, early and counter exits, signed vs unsigned CMP). They do not use a native trampoline, generated executable pages or an input-supplied address. The Win32 test uses compiler-emitted register instructions and samples flags with PUSHFD; POP EDX. compare.py checks for the six exact loop/snapshot encodings in executable PE32 text. No times are compared.

On this host the mathematical trip count, a real i686 process and Remu64 (both Windows client ABIs) agree on 59/59: EAX (visits), ECX (remaining) and the six CMP status flags. Remu64 reaches the expected end and retains the correct flags both through a host register read and through an uninterrupted guest PUSHFD. Substituting a NOP for the emulated address-size prefix makes the regression fail.

Pinned Unicorn 2.1.4 for Windows x64 reached the end with matching visit counts and counter values in every row. Full projected state (including flags) matched native on 49/59 rows without an API instruction cap, 51/59 with a nonbinding cap. The same disagreements were visible to guest PUSHFD, not just to host EFLAGS reads. These are separate comparisons on the same inputs, not 18 distinct failing programs. On one iteration of ordinary LOOPNE, starting with ECX=1 and EDX=0x80000000, native and Remu64 give arithmetic flags 0x881 after CMP 1,0x80000000. Unicorn gives 0x000 uncapped or 0x080 capped. Comparison exits **1** on observed state divergence; it is not a passing parity receipt. Invalid source logs or a wrong PE image are rejected separately.

## Reproduce

From the repository root, set REMU64_PRINT_COUNTER32_ROWS=1. Run the following command once each with TARGET=i686-pc-windows-msvc and x86_64-pc-windows-msvc, saving stdout separately and retaining the PE32 test executable named by Cargo on stderr:

    cargo +stable test --locked --offline -p remu64 --target TARGET --test address_size_override_test backward_counter_ -- --nocapture

Then run against an independently hash-verified Unicorn 2.1.4 Windows x64 installation:

    python -IB docs/evidence/mode32-backward-loop/compare.py I686_STDOUT X64_STDOUT I686_TEST_EXE

The gzipped stdout files are exact captures; their decompressed hashes and the tested PE32 hash are in comparison.json. A fresh build may have a different executable hash. The existing strict i686 test list includes this target; these cases supplement, and do not qualify or replace, the required general Mode32 differential.
