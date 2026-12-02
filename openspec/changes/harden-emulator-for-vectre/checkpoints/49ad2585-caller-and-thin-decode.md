# Windows caller and thin decode

Base `49ad2585`. The original standalone Windows x64 witnesses link the exact
same pinned Remu64/rdex libraries. Win32 guest cases on that host are not a
substitute for a native i686 host executable. The integration suites remain
under their existing Cargo targets.

| Check | Original result | Required candidate result |
|---|---|---|
| Real frame-preparation COW refusal | Three failures, two controls. Both Windows guest widths lose the typed memory-budget error; the 32-bit call can write upper arguments before the lower sentinel page is refused. | Preserve resource, limit and spent; leave the failed frame and registers untouched; retry on the same worker after extending quota; successful exact-ceiling Win32 frame has its original layout. |
| REP, nested flag, redirect | Six failures and two controls. The wrapper loses REP iteration/retirement events; child execution clears or imports the parent's flag. Explicit redirect with `HookAction::Stop` already works. | Delegate both callbacks without double retirement; preserve the paused REP state and parent flag; retain redirect and zero-count controls. |
| Admission of terminal Windows workers | Real quota refusal marks the raw engine terminal. Both calls then write guest stack and registers and return a wrapped error even though no second instruction executes. | Refuse before preparing any part of the call; no extra callback, changes to stack/registers or installed landing; return the discard diagnostic. |
| Sparse external instruction window | Both cold and warm execution refuse a complete `INC EAX` when the external source only holds the two required bytes. A truncated `MOV` correctly fails. The page-edge Owned/COW controls distinguish both instructions correctly. | Do not let an unavailable, unconsumed suffix refuse a complete instruction. Required bytes still fault with the right address and no retirement; cold and warm must agree. |

For A.3, the journal witnesses exercise four cases independently: an in-place
private prefix, a shared prefix that needs replacement, a newly materialized
prefix, and a later permission failure. Check physical backing identity as
well as bytes, retained quota and write-watch marks. An ordinary mixed bulk
write is not a suitable replacement: its staging can require a transient copy
of a private page even though the completed frame fits the quota.

The new-page rollback witness tests two different views by design. `read`
must still return the original backing bytes; `find_region` deliberately
searches only the COW overlay and must return no region there. An initial
Windows x64 run reached a bad test-only `unwrap` after the quota and byte
checks had already passed. The corrected test checks overlay absence,
retained quota, watched writes, and subsequent allocation of the other
page. A separate control kept a prefix page with the original bytes and
the test rejected it: the bytes alone cannot prove rollback. The corrected
COW suite and the other x64 candidate suites passed. Native i686 and
candidate Clippy are separate acceptance requirements; no gate is implied.
See `target/verification/quality-49ad2585/x64-scope-summary.json` and
`target/verification/quality-49ad2585/overlay-fixture-recheck/state.json`.

After the thin-decoder run, the shared Cargo artifact directory reported the
other worktree's `remu64` library as fresh: `write_atomic` was present in the
caller sources but absent from the library picked up by rustc. The caller
candidate is now checked on top of the exact thin-decoder commit with its own
target directory; the wide-IP candidate uses a different one. A reused
artifact with the correct pathname is not build provenance.

A later retry also exposed Python's capture of the old default working
directory: Cargo reported `wquality` as the source even with a new cache.
Build and Clippy now receive the selected worktree explicitly. Before the
build, Cargo metadata must agree on the workspace and artifact directory;
before executing a test, Cargo JSON must name its manifest and test source
inside that worktree. The routing control used real Cargo and rejected
`wquality` when the expected source was `wcaller`. The combined retry uses
a fresh build directory so an old binary cannot satisfy those checks by
coincidence.

For A.5, keep the full-window fast path. On a partial read with a precise fault
address, the failed output buffer is not evidence that a prefix was written.
Read a bounded prefix explicitly. Only a decode proved complete from those
bytes may avoid the suffix fault; if it needs the suffix, preserve the normal
fault callback and single retry. Revalidate exact execute rights on any
instruction accepted this way, including cache hits. Treat this as a separate
engine change; test suffix protection, repair, stop and address wrap before
making stronger guarantees about external backings. Reading chunks does not
make an external source a transactional snapshot.

Local verification: `target/verification/rdex-cow-frame-next/result.json`,
`target/verification/hook-contract-next/behavior/result.json`,
`target/verification/terminal-entry-49ad2585/result.json`,
`target/verification/thin-lookahead-49ad2585/result.json`.
No benchmark, full-gate or publication result is inferred from these witnesses.

Combined acceptance on top of `a63d4991`: 137 targeted tests and strict
Clippy passed on each of Windows x64/i686. Cargo metadata and artifact
paths identified the selected worktree and its separate build directory.
This is not a full strict gate or a remote publication.
