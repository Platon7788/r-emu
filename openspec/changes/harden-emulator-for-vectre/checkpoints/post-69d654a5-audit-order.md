# Ordered readiness work after 69d654a5

Scope: Remu64 and its direct rdex API, without a VectRE edit, build or
application smoke. Base `69d654a5`: focused repair matrix passed and the
broader x64/i686 matrix reports 212 passes on each host. Neither proves
a green strict gate. The audit was read-only; a source finding is not
a failing runtime regression until the named witness fails.

| Order | Work and evidence to close it |
|---|---|
| 1 | Qualified on `69d654a5`: 15 external `MemoryTrait` cases on each of Windows x64/i686, including remap and protection repair after a read, Mode16 truncation and wrap, stop and denied refresh. The same fixture failed all three test groups on the pinned `a5203fde` i686 library. Current execution needed no new engine patch. Keep the fixture in the existing `fetch_geometry_test` target. |
| 2 | Reproduce false normal return at public `WindowsEnvironment::call_guest` on Win32 and Win64. The source path is `rdex/src/winapi/exceptions.rs` (`GuestRun`, `run_owned`, `call_guest_inner`): plain `HookAction::Stop` can leave the generic flag clear. Use `RunStop::Until` at the dispatcher boundary, not the flag or a comparison with the current RIP. Retain the existing nested stopped-call error and landing logic. Keep real-return, explicit flag-stop, and deliberate IP-at-sentinel-but-stopped controls. Reuse `rdex/tests/h2_nested_stop_test.rs` rather than adding a test target. |
| 3 | Reproduce quota type loss during argument/sentinel writes on the real shared COW stack. Keep the existing injected hook-error cases as controls, not evidence of pre-run admission. Record whether each write committed. Accept typed refusal with the correct recovery/discard policy; check Win32 multi-write and Win64 separately. |
| 4 | Verify `GuestRun` REP delegation and nested parent/child stop policies. Before changing behavior, define which callback owner sees each event, what is retired, and which context a landing belongs to. Correct the conflicting `on_code` redirect documentation without silently changing legacy `emu_stop`. Test terminal worker refusal before frame writes. |
| 5 | Verify sparse lookahead and cold/warm decoder equivalence on Owned/COW/external backings. Distinguish a fully decodable instruction beside a hole from an instruction that needs a missing byte, and a fresh repair from an earlier chunk already observed. Document unsupported backing behavior rather than asserting snapshot atomicity. |
| 6 | Performance handoff for Opus: current engine digest differs from the checked-in record. Compare admitted paired absolute times and stock ratios with identical results, same toolchain/host and workload. No digest-only update, threshold relaxation, or claim of current relative speed from historical evidence. |
| 7 | On the exact final commit require an admitted stock benchmark, a standalone direct Rust consumer on Windows x64/i686, and the unmodified strict gate with all required hardware oracles. Only then perform the ordinary push and verify the actual remote `main` OID. A scoped green result does not qualify the release. |

The narrow typed-stop correction is preferable to changing the global stop
flag or using RIP alone: existing unwind and legacy callback behavior
have wider consumers, while a hook may stop after selecting the sentinel
without the engine observing an `Until` boundary. The test matrix can
falsify this design before it is adopted.

Initial regression: on the original engine running in a Windows x64 host,
both Win32 and Win64 guests returned `Returned(9)` in all six clean-stop
cases, including stops with IP already set to the current sentinel.
Actual return and explicit-stop controls passed. The first independent
i686 harness could not link; it is not evidence about behavior on that
host. The candidate passed the standing suites on Windows x64 and i686: 21 nested-call, five public outcome and seven fetch tests per host, with no failures or ignores.
