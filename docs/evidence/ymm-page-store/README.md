# Unmasked 32-byte store at a page boundary

Fixed Windows x64 hardware witness for the VMOVDQU test in
`remu64/tests/mem_fault_test.rs`. With 1, 15, 16, 17 or 31 bytes in a
writable page and the remainder either uncommitted or read-only, it accepts
only a write access violation at the assembled store and at the first byte
of the next page. It checks every readable byte of the two pages, repairs
the page, reissues the store and compares all 8192 bytes to the expected image.

Copy the two sources into scratch and run from an x64 Visual Studio prompt
on an AVX-capable Windows machine:

    ml64 /nologo /c fixed_store.asm
    cl /nologo /O2 /W4 /WX witness.c fixed_store.obj /Fe:witness.exe
    witness.exe

A passing run prints ten rows with `unchanged=yes retry=all8192` and exits 0.
This checks the state at a precise fault, not atomic visibility to another
thread on a successful store. Masked stores are a separate operation.

## Load fault and repair

`load_witness.c` uses the *first* instruction of the same assembler fixture:
a full-width load from its source argument. Build in the same x64 developer
prompt, with a copy of the files in scratch:

    ml64 /nologo /c fixed_store.asm
    cl /nologo /O2 /W4 /WX load_witness.c fixed_store.obj /Fe:load_witness.exe
    load_witness.exe

The filter accepts only the first read fault at that exact instruction and
the expected page. It repairs the test page, changes **all 32 source bytes**
(including the previously readable prefix), and returns to the original load
without editing the register context. The following store copies the loaded
value to an independent destination. For each of the five offsets, test the
second page both uncommitted and committed without access: ten rows with
`repair=1 fresh=32`. This witnesses the loaded value on this x64 machine;
Rust tests separately verify the embedder's hook/trace contract.
