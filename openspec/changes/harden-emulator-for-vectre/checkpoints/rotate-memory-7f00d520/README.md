# Full turns through carry still write their destination

At 7f00d520, RCL/RCR returned Ok before checking a memory destination when a nonzero masked count was a multiple of the carry-ring size. For byte operands this includes CL=9,18,27; for words CL=17. The value and carry can remain the same, but read permission alone does not suffice. This affected both guest modes and made a protected write invisible to a client.

The checked-in Win32/Win64 witnesses use fixed arithmetic instructions in ordinary executable images, on private, nonexecutable data. They run 56 rows per architecture: RCL and RCR, byte and word, seven counts, writable and read-only. On the writable page the computed result is checked against a carry-ring model. On the read-only page, only a Windows access violation specifically reporting a write to the exact operand address counts; unchanged bytes are checked as well. To reproduce from x86 and x64 MSVC developer prompts respectively:

    cl /nologo /O2 /W4 /WX witness.c /Fewitness.exe
    witness.exe

    ml64 /nologo /c /Fox64.obj x64.asm
    cl /nologo /O2 /W4 /WX witness.c x64.obj /Fewitness64.exe
    witness64.exe

Both handlers now take the regular destination-write path on a full turn; the other counts are unchanged. The Rust regression runs with cargo test --locked -p remu64 --test rcl_rcr_test. It checks error kind, address and width, unchanged data, defined flags and writable completion. Baseline: 16 false successes; modified: none; isolated restore: 16; reapplication: none. See receipt.json.

This is an emulator fix, not a repair of the unrelated 0x431 setup failure in the original Mode32 test runner. No acceptance test was removed or waived.
