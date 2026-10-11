# IDIV paired-dividend overflow — 2026-10-12

## Contract and scope

Baseline: `99ff51efa9f9f02e55bcdc7eab213ca3d57dfe3b`. Worktree:
`D:/tmp/vectre-remu-idiv-20261012`, branch
`fix/idiv-signed-overflow-20261012`. The owner authorized a local main merge
only after quality checks and independent review. No push is requested.

`IDIV RCX` (`48 F7 F9`) with RDX = `8000000000000000`, RAX = 0,
RCX = `FFFFFFFFFFFFFFFF` must report #DE: its quotient cannot fit in RAX.
The previous code divided Rust `i128::MIN` by -1 and panicked before checking
the destination range.

## Change

`execute_idiv` now uses `checked_div` before remainder calculation. Arithmetic
overflow returns the existing `EmulatorError::DivisionByZero`, also used for
quotient overflow. Normal range checks and register writes are unchanged.
There are no public API changes or new unsafe blocks.

`remu64/tests/idiv_fault_test.rs` covers 182 instruction states: seven valid
mode/width combinations, register and memory operands, paired minimum / -1,
zero divisor, both quotient overflow directions, exact destination bounds
and positive/negative quotient and remainder controls. Its independent
witness computes unsigned magnitudes and checks the signed destination bound
before applying the sign; it never performs signed i128 division.

Fault controls preserve RAX/RDX/RCX, five other GPRs, RFLAGS and all 8 KiB of
mapped memory. Successful controls also check AL/AH and AX/DX upper-bit
preservation and EAX/EDX zero extension. Successful IDIV flags are undefined
architecturally and are not compared.

## Red and green evidence

Before the fix, the permanent regression failed at arithmetic.rs:412:

```text
attempt to divide with overflow
test result: FAILED. 2 passed; 1 failed
```

After the fix, `cargo test -p remu64 --test idiv_fault_test --test mul_div_test`
passed: new tests 3/3, existing MUL/DIV tests 10/10. The final full suite also
passes the strengthened successful upper-bit controls.

## Limits

This is a divide-error return fix, not a complete guest exception dispatcher
or a claim of full IDIV coverage. The engine currently advances RIP before
dispatching an instruction (`engine.rs`); this change does not alter fault RIP
rollback. It verifies data-register / flags / memory preservation on the
covered faults. Existing non-faulting hardware differential cases complement
the arithmetic witness; intentionally faulting IDIV is not executed in the
host JIT, where an unhandled exception would terminate the harness.

## Validation

Builds and test scratch stay on D: (`CARGO_TARGET_DIR` is absolute,
`D:/tmp/vectre-remu-idiv-20261012-target`; TMP/TEMP is
`D:/tmp/remu-idiv-tmp`). Checks after the benchmark use four build jobs.

`cargo fmt --all --check` and `git diff --check`: passed.

Final `let Some/else` source: standard `cargo xtask bench`, on the host reserved
from competing project builds, passed all four unchanged reference bands.
Measured ratios: decode_share 0.5385, straight_vs_hot 0.9201,
cold_vs_hot 1.4959, modelled_share 0.9978. Engine digest:
`1fc7df6d151527fa`, 40 source files.
The record keeps its old reference figures and adds this dated validation;
it does not claim unchanged performance. Individual workload timing spreads
reached 44.6 percent; absolute costs remain observations, not thresholds.

The first full strict remu64 run stopped at the authority guard: differential
569 passed, one failed because measured hand-written binaries were now 126
(recorded 125) and encodings 1148 (recorded 1142). The source floors are raised
to the measured 126/1148. The official census re-take passed 46 tests and
updated only these two counts and its UTC date, 2026-10-11. Both README marker
cells follow the authority. No ceilings or exclusion lists are relaxed.

The final `let Some/else` source's repeated full test, with every strict oracle
variable from xtask's ORACLE_STRICT_ENV exported and BLESS absent, passed:
1877 unit/integration tests and one doctest (1878 total passed). Two ignored
tests are separate and are not included in that total. This run includes the
strengthened upper-bit controls and the hardware differential oracle.
Log: `D:/tmp/remu-idiv-tmp/remu64-let-else-final.log`.

The intermediate form's xtask guard caught eager error construction/drop
through `ok_or` (289 guards passed, one failed). The final source uses
`let Some(quotient) = checked_div(..) else`
and constructs the divide error only on failure; the guard is not relaxed.
Both strict clippy variants passed again on the final source:
`--workspace --all-targets` and `-p remu64 --lib`, each with `-D warnings`.
Logs: `D:/tmp/remu-idiv-tmp/clippy-{workspace,lib}-final.log`.

Final `cargo test --offline -p xtask`: all 290 guards passed, none failed or
ignored, including eager errors, performance digest, census/README authority,
file-size and API breakage injection controls. Log:
`D:/tmp/remu-idiv-tmp/xtask-guards-final.log`.

Strict rustdoc is a **pre-existing failure**, not a pass. With
RUSTDOCFLAGS=`-D warnings`, public docs have 13 actual diagnostics (six
redundant explicit links, six private-item links, one unresolved link), and
private docs have 38 (eight redundant links, six private-item links, 24
unresolved links). Each also ends with rustdoc's failure summary. Both modes
were re-run on a clean detached baseline 99ff51ef worktree with the same
toolchain/environment and a separate D: target. The complete diagnostic
blocks from the first error through EOF match the final source tree byte for byte:
**no new documentation diagnostics**. Unrelated baseline docs were not fixed.
Logs: `D:/tmp/remu-idiv-tmp/doc-{public,private}-{final,baseline}.log`.

Independent source, test, performance and authority review approved the scope.
All relevant final tests, strict lints, guards and the benchmark passed;
strict docs retain only the explicitly proven baseline diagnostics. Review
treats the byte-identical baseline documentation failures as an existing
limitation of this scoped correction. The branch will be committed and merged
locally with `--ff-only` after confirming that main is still the tracked-clean
baseline; its two pre-existing untracked files are preserved. The xflow change
remains open for human archival. No push is performed.
