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
