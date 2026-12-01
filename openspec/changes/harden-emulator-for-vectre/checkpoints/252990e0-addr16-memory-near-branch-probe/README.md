# JNO/JAE rel16 diagnostic, not qualification of the 47-form group

In an x86 MSVC developer shell, assemble the fixed subjects with
`ml /nologo /c /coff /Fobranch_fixed.obj branch32.asm` and link
`cl /nologo /Od /W4 /WX branch32.c branch_fixed.obj /Febranch_od.exe`.
Run the executable and repeat with /O2. Each output row is:
opcode index (0=JNO, 1=JAE), controlling flag, native instruction address,
calculated 16-bit target, path (0=fallthrough, 1=Win32 exception), access kind,
context EIP, exception address, accessed address, captured flags. Absolute
addresses can differ across builds and launches. Every taken observation must
be an execute access violation on exactly that low target; all uncaptured
exception fields are zero for fallthrough. The low 64 KiB must be unmapped.

The standalone Rust program takes the two capture paths as arguments and
uses the public remu64 API. It maps the native code address in guest memory,
steps each of the two fixed conditions, and checks the address and kind of
the subsequent guest fetch or the untaken fallthrough. No host low page is
mapped. These eight observations are not 47-form qualification.
