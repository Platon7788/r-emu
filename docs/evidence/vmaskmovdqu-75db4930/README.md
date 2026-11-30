# VEX masked byte store

Baseline 75db4930 rejected C5 F9 F7 C1 in both guest modes. The candidate
dispatches it through the legacy masked-byte store. No CPUID change.

The attached standalone client was built as a Rust 2024 binary with a path
dependency on the candidate remu64 crate and run on Windows x64, with AVX
required. Its 65,536 choices of enabled byte lanes are exhaustive for the
selection bits, not for the data values, lower mask bits, addresses or faults.
It compared the 18 bytes (16 at the destination plus two guards) directly
between emulator, fixed local hardware store and an independent reference for
both simulated modes. The hardware leg of this exhaustive probe was **x64**.
The two lines in exhaustive.txt are its literal output; it exited zero. No
speed measurement. A low-bit-instead-of-high-bit mutation of the handler
failed the checked-in guest regression; no mutation is in the shipping tree.

The durable small regression can also run natively in a 32-bit test process:

    cargo +stable test --locked -p remu64 --test vmaskmovdqu_test
    cargo +stable test --locked --target i686-pc-windows-msvc -p remu64 --test vmaskmovdqu_test

Set REMU64_REQUIRE_AVX=1 to require the fixed native store. Both host ABIs
passed all three tests with that setting. The normal differential target
additionally compares a single VEX masked store into its own mapped scratch
page (avx::vex_masked_byte_store_to_scratch). This is not evidence for the
entire differential target, native exception ordering or AVX-512.
