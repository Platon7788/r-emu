# Mode32 research: what fails, and what can independently judge the guest

## Findings on this machine

The RCL/RCR memory-write bug and the intermittent Mode32 setup exception are distinct. The [rotate checkpoint](../../../openspec/changes/harden-emulator-for-vectre/checkpoints/rotate-memory-7f00d520/README.md) contains ordinary Win32 and x64 processor witnesses; they report a write to the protected operand. Intel describes the carry ring and storage to the destination under [RCL/RCR/ROL/ROR, Vol. 2B](https://cdrdv2-public.intel.com/782151/253667-sdm-vol-2b.pdf). No new rotate change is justified by the setup failure.

We rebuilt the [fixed one-byte SALC reproducer](../../../openspec/changes/harden-emulator-for-vectre/checkpoints/fixed-salc-64427fe9/README.md) at its pinned base. In one interleaved series, the same binary, input, required oracle and host lock failed four out of four times without a debugger, and passed four out of four under CDB. The uninstrumented plain failures followed 1481, 980, 3441 and 807 verified comparisons. Four paired debug passes do not make the runner reliable. The debugger reported all 28 expected first-chance write faults in a separate positive control. The setup failure itself was *not* observed under CDB. Debugging changes [Windows exception dispatch](https://learn.microsoft.com/en-us/windows/win32/debug/exception-dispatching); these results do not establish which change matters.

Without a debugger a separate native observer compiled against the Windows SDK read the same EXCEPTION_RECORD that was supplied to the harness, before Rust interpreted it. It copied only the code, instruction address, count and bounded parameters; printing was deferred until after the test unwound. In all four failures: 0xc0000005, two parameters, [3, 0], ExceptionAddress 0x20050431, outside the one-byte guest. Thus 3 is not introduced by the Rust formatter. This is a second interpretation of the same record, not a second OS reporter. Microsoft documents [0, 1 and 8 as the access types](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record); there is no documented meaning for 3 on that page. Neither a write to address zero nor a particular Windows mitigation is established. No protection was changed.

## Supported alternative, and actual admission result

Use the Windows loader to start a normal PE32 worker, restrict it to fixed test functions, and send numerical inputs over process pipes. On an x64 processor the x86 instructions in that worker execute [on the processor](https://learn.microsoft.com/en-us/windows/win32/winprog64/performance-and-memory-consumption). This is not a statement about ARM64. Microsoft documents [cross-bitness process launch and IPC](https://learn.microsoft.com/en-us/windows/win32/winprog64/interprocess-communication), [redirected child streams](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output), and the [process/native machine identifiers](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2).

The pilot checks the identities of both *running* processes, waits for both to finish, and independently checks completeness, row order and values. On ccfa560f, freshly executed Remu and PE32 each matched the arithmetic model for all 320 original SALC EAX and seven-flag inputs (mask 0xcd5). Emulated IP was also required to reach the next byte. An actual PE32 worker given 319 inputs exited normally but its result was rejected; a duplicated row and a one-bit error were rejected too. The old expected-output columns were not used. The pilot is not a replacement verdict for the full GPR/SIMD, memory, fault or reach assertions of the original suite. No peer timing was performed.

## Reproduce the supported pilot

On Windows x64 with stable Rust and the i686-pc-windows-msvc target, in a disposable worktree based on this commit:
1. Copy this directory's remu_rows.rs to remu64/examples/research_salc_rows.rs in that worktree.
2. Build the x64 runner with cargo +stable build --offline --locked -p remu64 --example research_salc_rows (use Cargo's reported executable).
3. Build the fixed PE32 fixture from openspec/changes/harden-emulator-for-vectre/checkpoints/fixed-salc-64427fe9/pe_rows.rs with rustc +stable --edition=2024 --target i686-pc-windows-msvc -C opt-level=2 -o PE32_EXE.
4. Run python -IB docs/research/mode32-native-admission/live.py PE32_EXE X64_REMU_EXE under the existing xtask host lock. See receipt.json for results and log digests.

## Decision

Keep the strict gate red. Reject a debugger-only pass and a successful child with missing observations. For a production native Mode32 backend, qualify one entire original roster first: same input identity, all architecturally required fields and fault metadata, every reach assertion, equality and deliberately corrupted controls. Then inventory the remaining tests against the same criteria; a test without an equivalent witness stays open. Final acceptance remains an unmodified-policy full local gate on the commit to push. The present experiment identifies the failure boundary and rules out a reporting discrepancy, not the underlying cause.
