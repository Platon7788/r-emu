# Win32 conditional writes: independent, untimed observations

16 predicates × 4 register forms (SETcc DL/DH, CMOVcc DX/EDX from CX/ECX) × 64 status-flag combinations × 2 operand pairs = 8,192 cases. The Win32 test executes fixed native instructions and compares their actual EDX and six status flags against a truth table, then checks Remu64's register state, flags and next IP. The peer collector compares every row to a separate Unicorn Mode32 execution. It checks the eight architectural GPRs, EIP and EFLAGS from both emulators, and the two native observations. Guest registers are listed in encoding order, EAX to EDI.

To reproduce at the repository root using PowerShell 7, the i686 MSVC Rust target and the trusted Windows x64 Unicorn 2.1.4 wheel:

```powershell
$env:REMU64_PRINT_COND32_ROWS = '1'
cargo +stable test --frozen -p remu64 --target i686-pc-windows-msvc --test x86_legacy_opcodes_test win32_conditional_writes_preserve_unselected_bits -- --exact --nocapture > target/cond32-rows.txt
if ($LASTEXITCODE -ne 0) { throw 'Win32 comparison failed' }
Remove-Item Env:REMU64_PRINT_COND32_ROWS
python -B docs/evidence/unicorn-2.1.4-win64/mode32-cond/compare.py target/cond32-rows.txt target/cond32-receipt.json
if ($LASTEXITCODE -ne 0) { throw 'peer comparison failed' }
```

Compare the generated row digest with the [recorded result](receipt.json). These are supplemental full-flag-matrix observations, not the strict differential suite's seeded draws or census. No memory operands, complete host register snapshots, or speed measurements are covered.
