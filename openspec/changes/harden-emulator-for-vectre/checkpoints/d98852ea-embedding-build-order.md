# An embedding pack launch must follow its own build

OpenSpec checkpoints 4.3 / 5.2 remain open. No engine, public API, perf record or fixture change.

The schema-18 collector runs programs after building them. The offline pair checker did not consistently check that ordering: on the genuine 014310f1 receipt, moving only a core REP, fork/reset or memory-hook launch before its core build still passed in either profile (6/6 invalid variants accepted). This is an evidence-validation defect, not a finding that either real run used stale binaries.

The checker now needs both a preceding xtask runner build and the preceding Cargo producer for each claimed program. It checks all launch events, not just the first matching output, and does not enforce the relative order of independent targets. The receipt format and historical signed-off run data stay unchanged. This check is chronological, not cryptographic proof that a process ran.

The real minimal/default pairs for 014310f1 and 96ac7151 still pass. Each now rejects 156 invalid variants, including 22 new early-launch controls. Reordering two independent, already-built core test programs still passes. Reproduce with `python -B rdex/tests/embedding_pack/test_pair.py <minimal-receipt> <default-receipt>`. No full-gate or current live-profile verdict is implied.
