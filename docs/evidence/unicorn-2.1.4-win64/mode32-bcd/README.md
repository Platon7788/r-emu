# Win32 decimal-adjust arithmetic

An ordinary i686 test executes AAA, AAS, DAA, DAS, AAM (10 and 7) and AAD (10 and 7) as fixed instructions. No runtime-supplied host code. For each form, it compares every AX and all incoming CF/AF combinations, with a varying upper EAX: 2,097,152 comparisons. It checks full EAX, only the status bits defined by that instruction, and guest EIP. The native calculation supplies EAX/flags, not a native EIP, memory, or a full context snapshot.

To reproduce from the repository root with the i686 MSVC Rust target, PowerShell 7 and an already trusted Python environment containing the pinned Windows x64 Unicorn wheel:

```powershell
$env:REMU64_PRINT_BCD32_ROWS = '1'
try {
  cargo +stable test --frozen --release -p remu64 --target i686-pc-windows-msvc --test x86_legacy_opcodes_test win32_bcd_adjusts_match_silicon -- --exact --nocapture > target/bcd32-rows.txt
  if ($LASTEXITCODE -ne 0) { throw 'Win32 comparison failed' }
} finally {
  Remove-Item Env:REMU64_PRINT_BCD32_ROWS
}
python -B docs/evidence/unicorn-2.1.4-win64/mode32-bcd/compare.py target/bcd32-rows.txt target/bcd32-receipt.json
if ($LASTEXITCODE -ne 0) { throw 'peer comparison failed' }
```

For the peer subset AH = (37 * AL + 11) modulo 256; every AL and every AH occurs once per form/flag pair, not all AX combinations. The [receipt](receipt.json) records 8,192 of 8,192 matched EAX, masked flags and guest EIP results. This does not compare speed, test a base-zero divide exception, or clear the original strict differential run.
