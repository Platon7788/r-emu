# Independent fixed-input Remu64 caller

This workspace is separate from the kit's bundled host and does not use any VectRE code. Use the Remu64 source kit at commit 77d74b4c; its ZIP SHA-256 is a314e16ef540e3564de86a47ad7b0f107b6164d8373be169cfa1ff4117b5392d.

Extract the source kit into a directory named 'kit 1' and extract this ZIP into a sibling named 'external'. Thus the Cargo.toml in external refers to ../kit 1/engine-kit/remu64. From external/, using PowerShell 7 or a UTF-8 shell:

    cargo +stable --config "../kit 1/engine-kit/.cargo/config.toml" run --target x86_64-pc-windows-msvc --offline --locked > x64.csv
    python -IB verify.py x64.csv
    cargo +stable --config "../kit 1/engine-kit/.cargo/config.toml" run --target i686-pc-windows-msvc --offline --locked > x86.csv
    python -IB verify.py x86.csv

Requires Python 3.11+, stable Rust with the selected target, and a working Windows linker. This workspace has its own lockfile and no engine default features. The two ABI observations from the qualification run are included in observed/; verify.py can also recheck either saved CSV without Cargo or an emulator.

A fixed six-instruction arithmetic program starts at 0x1fff so the first instruction crosses separately mapped executable pages. For each of eight seeds and both guest modes, all 32 ways to split after any subset of the five internal boundaries are run. Each call must report InstructionLimit, count retired instructions cumulatively, resume at the previous RIP, and preserve both mapped pages. At each stop the verifier compares RIP, accumulator, counter, preserved base register, and arithmetic flags masked by 0x8d5 with a fixed table from independent integer arithmetic; accumulator/counter and masked arithmetic flags were cross-checked against 96 previously captured processor observations. This is not a new hardware run, a throughput measurement, a whole ISA proof, or a full release gate.
