# Hardening wave 2 — the audit's findings, as tasks

> **STATUS: COMPLETE, 2026-09-18.** Every task merged to `main` through a fresh implementer, a task review, and a whole-branch review. Two places where the tree diverged from this text on purpose, both ruled and ledgered: **Task 1** — the brief's invalidation-on-every-mutator design could not be falsified (a stale map key is re-fetched live and `contains`-checked), so the invalidation stores were removed and the invariant documented instead; **Task 5** — the "known live defect" in `execute_vex_shift` had been fixed on 2026-09-06, one day after the note it was taken from; what the task found instead was that `.from_memory()` and `shape_equivalence`'s draw could not see a count read from the wrong operand half, and it closed that. Measured outcome: `cargo xtask bench` straight_line −20%, cold_line −14%, exec_check −27% (record re-taken); two engine defects fixed (POPF at CPL 3, VZERO* scope outside 64-bit mode); rdex structure census with 5 PE + 8 minidump `ignored` rows as the next queue.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the 2026-09-17 code audit (see `DOREALIZATSIYA.md`, journal) into merged, measured changes: a memory-lookup fast path measured by `cargo xtask bench`, the dead and legacy surface removed, an inventory-and-exemptions census for rdex's PE/minidump readers, and two oracle waves against the blind spots the twin rule and the one-shape probe cannot see.

**Architecture:** Five independent tasks, each in its own git worktree, each producing a patch the controller applies to `main`, gates (`cargo xtask gate`), and commits. Implementers do **not** commit, do **not** run `cargo xtask bench`, and do **not** run `cargo xtask gate` (it holds the build lock for ~12 minutes and fights sibling worktrees). The controller runs bench and gate on the merged tree and quotes their final lines in the commit.

**Tech Stack:** Rust 1.98 (`rust-toolchain.toml`), edition 2024, `iced-x86` 1.21 (`code_asm`), the differential oracle in `remu64/tests/differential/`, `object` 0.40 in rdex.

**Spec:** the audit report in this session and `docs/CLAIMS.md` (vocabulary: Implemented ≠ Tested ≠ Differentially compared ≠ Complete). `CLAUDE.md` is binding for build, gate and conventions; the method's six numbered rules are in `docs/plans/production.md` ("The method that has found every real bug…"), not in `CLAUDE.md`.

## Global Constraints

- Toolchain `stable` pinned by `rust-toolchain.toml`; MSRV `rust-version = "1.98"`. Do not touch either.
- `cargo fmt --all` and `cargo clippy --workspace --all-targets -- -D warnings` must be clean before you report. Run `cargo clippy -p <crate> --all-targets -- -D warnings` for the crates you touched; the controller runs the workspace.
- **No `\` line continuation inside a user-visible string literal** (xtask test `no_string_literal_carries_indentation_baked_into_the_middle_of_it` refuses it). One long line is fine.
- `unsafe` is forbidden in `remu64`, `remu64-protocol`, `remu64-tui`; `rdex` has exactly one allowed block. Add none.
- **Public API of `remu64` / `rdex` is consumed by VectRE** (`D:\GitHub\Rust_Projects\VectRE`, path-deps). VectRE uses: `PeImage::load`, `PeInspect`, `read_pe_imports`, `MinidumpLoader`, `MinidumpMemory`, `Engine`, `Register`, `Permission`, `remu64::memory::*`, `rdex::process_trait::*`. Do not rename or change the signature of any of those. Removing something *not* in that list is allowed only where a task says so, and the commit message must say "breaking: … VectRE does not use it (grep on 2026-09-17)".
- A change under `remu64/src` owes `perf.recorded` an `engine-digest:` update — **the controller does that**, not you. Do not edit `remu64/benches/perf.recorded`.
- Every new oracle case must be reachable under the strict variables (`REMU64_REQUIRE_MODE32=1`, `REMU64_REQUIRE_AVX=1`, …) and must move a census floor in `remu64/tests/differential/census.rs` in the same change, with the argument beside the number (read the neighbouring paragraphs for the house style). A floor that sits below its measurement is slack; the census prints `is N, measured M` when that happens — set it to M.
- Rule 3 of the six rules in `docs/plans/production.md` ("The method that has found every real bug…"): a green test is not evidence. For every test you add, inject the defect it claims to catch, watch it go red, restore, and **quote both runs in your report**.
- Never leave an injection in the tree: after every rule-3 probe, `git diff --stat` must show only your intended changes.
- Do not run two `cargo` invocations concurrently in your worktree. Never pipe a long cargo run through `head`/`grep -m` (SIGPIPE kills it mid-restore); redirect to a file, test `$?`, then read the file.
- Worktree first line: `git rev-parse HEAD` must print `1cbb79b` or a descendant; if it prints something older, STOP and report.
- Report file: `<worktree>/.superpowers/sdd/report-task<N>.md`, containing: files touched, the exact commands run with their final `test result:` lines, every rule-3 injection with the red output, open questions. The controller merges from the worktree diff (`git -C <worktree> diff` plus untracked files); untracked new files must be listed in the report.

---

### Task 1: One-slot region cache in `OwnedMemory` and `CowMemory`

**Files:**
- Modify: `remu64/src/memory.rs` (`OwnedMemory` struct ~line 751, its `find_region`/`find_region_mut` ~778–805, `map`/`unmap`/`protect`/region-splitting helpers ~375–470; `CowMemory` struct ~881, its `find_region`/`find_region_mut` ~1107–1155, `write`/`write_code`/`map`/`unmap`/`protect`)
- Test: `remu64/tests/memory_model_test.rs` (append), `remu64/tests/mem_fault_test.rs` (read to understand the fault paths; do not change)

**Interfaces:**
- Consumes: `MemoryTrait<PS>` as it stands (`find_region(&self, addr) -> Option<MemoryRegionRef<'_>>`, `find_region_mut(&mut self, addr) -> Option<MemoryRegionMut<'_>>`).
- Produces: no public signature change. `OwnedMemory` and `CowMemory` stay `Send + Sync` — use `std::sync::atomic::AtomicU64` (Relaxed) for the cache slot, **not** `Cell` (a `Cell` would silently remove `Sync` from a public type VectRE holds).

**Why:** every guest memory access walks `BTreeMap::range(..=addr).next_back()`; `CowMemory` walks its overlay *and* its base. `MinidumpMemory` already caches its last region (`last_region: RefCell`); the two owned backings do not. A one-slot cache keyed on the region's start address turns the common case (same page as the previous access) into one `BTreeMap::get` + one range check. It is measured by the controller with `cargo xtask bench` after merge; your job is correctness under every mutation of the map.

- [ ] **Step 1: Write the failing invalidation test**

Append to `remu64/tests/memory_model_test.rs`:

```rust
/// A one-slot lookup cache is only correct if every mutation of the region
/// map empties it. Each arm below performs one mutation after a lookup has
/// primed the slot, then asks for the same address and checks the answer
/// is the *new* truth. A cache that survived any of these would answer with
/// a region that no longer exists, or with the old permissions.
#[test]
fn the_region_cache_is_emptied_by_every_mutation_of_the_map() {
    use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

    // unmap: the cached region is gone.
    let mut m = OwnedMemory::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE).unwrap();
    assert!(m.find_region(0x1800).is_some());
    m.unmap(0x1000, 0x2000).unwrap();
    assert!(m.find_region(0x1800).is_none(), "unmap must empty the cache");

    // protect: the cached region's permissions changed.
    let mut m = OwnedMemory::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE).unwrap();
    assert!(m.find_region(0x1800).is_some());
    m.protect(0x1000, 0x2000, Permission::READ).unwrap();
    assert_eq!(m.permissions(0x1800).unwrap(), Permission::READ, "protect must be visible through the cache");

    // split: a protect over half the region splits it; the cached start no
    // longer covers the address.
    let mut m = OwnedMemory::new();
    m.map(0x1000, 0x2000, Permission::READ | Permission::WRITE).unwrap();
    assert!(m.find_region(0x2800).is_some());
    m.protect(0x2000, 0x1000, Permission::READ).unwrap();
    assert_eq!(m.permissions(0x2800).unwrap(), Permission::READ);
    assert_eq!(m.permissions(0x1800).unwrap(), Permission::READ | Permission::WRITE);

    // map after unmap: a new region at the same start with different perms.
    let mut m = OwnedMemory::new();
    m.map(0x1000, 0x1000, Permission::READ).unwrap();
    assert!(m.find_region(0x1000).is_some());
    m.unmap(0x1000, 0x1000).unwrap();
    m.map(0x1000, 0x1000, Permission::READ | Permission::EXEC).unwrap();
    assert_eq!(m.permissions(0x1000).unwrap(), Permission::READ | Permission::EXEC);

    // A miss must not be cached: mapping the page after a miss makes it hit.
    let mut m = OwnedMemory::new();
    assert!(m.find_region(0x5000).is_none());
    m.map(0x5000, 0x1000, Permission::READ).unwrap();
    assert!(m.find_region(0x5000).is_some(), "a cached miss would hide a later map");
}
```

Add the same shape for `CowMemory<OwnedMemory>`: prime through a read, then `write` (which creates an overlay page), then `unmap`/`protect`/`map` on the cow, and assert `find_region`/`permissions` answer the new truth each time. Read `remu64/tests/memory_model_test.rs`'s existing `CowMemory` tests for how one is constructed (`CowMemory::new(base)`).

Check the exact names of `Permission` constants and of `unmap`/`protect` in `remu64/src/memory.rs` before writing; adjust the test to the real API rather than the other way round.

- [ ] **Step 2: Run the test — it should pass on the current tree (no cache yet)**

Run: `cargo test -p remu64 --test memory_model_test the_region_cache -- --nocapture > t1-before.txt 2>&1; echo $?`
Expected: PASS. This test's job is to go red the moment a cache is added *without* an invalidation. That is the rule-3 injection in Step 5.

- [ ] **Step 3: Implement the cache in `OwnedMemory`**

```rust
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// "No cached region." Region starts are page-aligned, so `u64::MAX` is
/// never a start.
const NO_REGION: u64 = u64::MAX;

pub struct OwnedMemory<const PS: u64 = DEFAULT_PAGE_SIZE> {
    regions: BTreeMap<u64, MemoryRegion>,
    /// Start address of the region the last successful `find_region` hit.
    /// A pure accelerator: every path that mutates `regions` resets it to
    /// [`NO_REGION`], and a miss is never cached, so a stale slot cannot
    /// exist. Relaxed is enough — this is a single-threaded engine's hint,
    /// and a wrong hint is re-checked by `contains` before it is believed.
    last_hit: AtomicU64,
}
```

`find_region`:

```rust
fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
    let hint = self.last_hit.load(Relaxed);
    if hint != NO_REGION
        && let Some(region) = self.regions.get(&hint)
        && region.contains(addr)
    {
        return Some(region.as_ref());
    }
    let (start, region) = self.regions.range(..=addr).next_back()?;
    if !region.contains(addr) {
        return None;
    }
    self.last_hit.store(*start, Relaxed);
    Some(region.as_ref())
}
```

`find_region_mut` the same with `range_mut`/`get_mut` (store the hint before taking the `&mut`, or copy `*start` first — the borrow checker will tell you). In `map`, `unmap`, `protect` and every helper that inserts into or removes from `self.regions` (`unmap_range`, the split helper around line 434, `Clone`/`Default` if they build the map), set `self.last_hit.store(NO_REGION, Relaxed)` **after** the mutation. Do it in one place per mutator, at the top, so a new mutator added later is the only way to forget it — and write a comment on the field saying exactly that.

- [ ] **Step 4: Implement the cache in `CowMemory`**

Same field, keyed on the **overlay** map only: `find_region` checks the overlay hint, then the overlay range, then falls through to the base exactly as today. Every overlay mutation (`write`/`write_code` creating a page, `map`, `unmap`, `protect`, `reset`/clear if one exists) resets it. Do **not** cache base hits — the base may be a `MinidumpMemory` with its own cache, and a `Rc<dyn MemoryTrait>` base can be shared.

- [ ] **Step 5: Rule 3 — inject the missing invalidation and watch Step 1 go red**

Comment out the `store(NO_REGION)` in `unmap` only. Run: `cargo test -p remu64 --test memory_model_test the_region_cache > t1-red.txt 2>&1; echo $?`. Expected: FAIL with "unmap must empty the cache". Restore; `git diff --stat` must show only `memory.rs` and `memory_model_test.rs`. Repeat once for `protect` (expect the "protect must be visible" assertion). Quote both red outputs in the report.

- [ ] **Step 6: The whole memory surface**

Run: `cargo test -p remu64 --test memory_model_test --test mem_fault_test --test memory_adapters_test --test shape_equivalence > t1-all.txt 2>&1; echo $?` and `cargo test -p rdex --test pe_process_test --test minidump_context_test > t1-rdex.txt 2>&1; echo $?`. Expected: every `test result:` line `ok`. Then `cargo clippy -p remu64 -p rdex --all-targets -- -D warnings` and `cargo fmt --all`.

- [ ] **Step 7: Report**

`.superpowers/sdd/report-task1.md`: the two red runs, the final green lines, and one sentence on what a `MemoryRegionMut` borrow forced you to do in `find_region_mut`. **Do not run `cargo xtask bench`.** The controller measures on an idle host and writes the number into `perf.recorded`.

---

### Task 2: Remove the dead surface, drop `byteorder`, answer CPUID leaf 2 architecturally

**Files:**
- Modify: `rdex/src/tracer.rs` (remove `trace_memory_access`, `trace_call`, `trace_return`, `set_full_trace`, `is_full_trace_enabled`, the `full_trace` field and the header paragraph that says they are called by nothing), `rdex/src/executor.rs:~613` (`set_full_trace` call site), `rdex/src/winapi/mod.rs` (`float_arg`), `rdex/src/vm_context.rs` (`reserve_stack_space`), `rdex/src/pe_process.rs` (`with_client_id`), `rdex/src/executor.rs` (`is_tracing_enabled`)
- Modify: `remu64-protocol/src/lib.rs` (replace every `byteorder` use with `u32::from_le_bytes`/`to_le_bytes` etc.), `remu64-protocol/Cargo.toml` (drop the dependency), `Cargo.lock` (via `cargo update -p byteorder --precise` is wrong — just build; cargo rewrites the lock)
- Modify: `remu64/src/engine/instructions/system.rs:~307` (CPUID leaf `0x02`)
- Test: `remu64/tests/cpuid_test.rs` (append one test), `remu64-protocol` unit tests (existing six serialisation tests must stay green)

**Interfaces:**
- Consumes: nothing new.
- Produces: `rdex::tracer::InstructionTracer` loses five methods and one field. **Breaking, and allowed**: VectRE does not reference any of them (grep on 2026-09-17: `is_tracing_enabled|entry_va|with_client_id|get_pdb_info|is_full_trace_enabled|trace_memory_access|trace_call|trace_return|reserve_stack_space|float_arg|set_timeout` — zero hits under `../VectRE`). Keep `entry_va` (new, plausible consumer), `get_pdb_info` (feature-gated) and `set_timeout` (protocol tuning knob).

- [ ] **Step 1: Delete the dead tracer API**

Remove the five methods and the `full_trace` field. Fix the two constructors that set `full_trace: false`. Rewrite the module header so it no longer promises call/return/memory lines: say that `remu64::trace::DeltaRecorder` is the structured trace and this tracer is the human-readable instruction listing. Build: `cargo build -p rdex 2> t2-build.txt; echo $?` — the compiler lists every other site that referenced them (expect `executor.rs`). Remove `set_full_trace`'s caller by deleting the executor method that wrapped it if it has no other purpose; if it is public, keep a `#[deprecated]`-free removal and name it in the report as breaking.

- [ ] **Step 2: Delete `float_arg`, `reserve_stack_space`, `with_client_id`, `is_tracing_enabled`**

Before each deletion run `grep -rn "<name>" --include=*.rs . ../VectRE` and paste the (empty) result into the report. If any has a hit outside its definition, keep it and say so.

- [ ] **Step 3: `byteorder` → std**

In `remu64-protocol/src/lib.rs`, every `ReadBytesExt`/`WriteBytesExt` call becomes an explicit `from_le_bytes`/`to_le_bytes` over a fixed-size array read with `read_exact`. Delete the dependency line. Run: `cargo test -p remu64-protocol > t2-proto.txt 2>&1; echo $?`. Expected: same test count as before (read it from `git stash; cargo test -p remu64-protocol; git stash pop` if unsure), all `ok`. Rule 3: flip one `from_le_bytes` to `from_be_bytes`, run, expect a red serialisation test, restore, quote it.

- [ ] **Step 4: CPUID leaf 2**

Read `execute_cpuid`'s leaf table in `system.rs` and check whether leaf `0x04` (deterministic cache parameters) is answered. Then:
- if leaf 4 is answered: leaf 2 returns `EAX = 0x0000_00FF | 0x01` shape — i.e. `AL = 0x01` (one iteration, SDM Vol. 2A CPUID leaf 02H), and descriptor byte `0xFF` in `EAX[15:8]` ("cache descriptors are in leaf 4"), all other bytes `0x00` (null descriptor), `EBX = ECX = EDX = 0`;
- if leaf 4 is not answered: `EAX = 0x0000_0001`, `EBX = ECX = EDX = 0` — "one iteration, no descriptors", which is architecturally valid and is what a hypervisor with no cache topology reports.
Write which arm you took and why in the code comment. Add to `remu64/tests/cpuid_test.rs`:

```rust
/// Leaf 2 used to return all zeros "for simplicity". AL = 0 would tell a
/// guest to execute CPUID leaf 2 *zero* times, which no processor says;
/// the SDM fixes AL at 01H.
#[test]
fn leaf_two_reports_one_iteration() {
    // build an engine, execute `cpuid` with EAX=2 the way the file's other
    // tests do, then:
    assert_eq!(eax & 0xFF, 0x01);
}
```

Rule 3: set AL back to 0, watch it go red, restore, quote.

- [ ] **Step 5: Whole-crate checks**

`cargo test -p rdex > t2-rdex.txt 2>&1; echo $?`, `cargo test -p remu64 --test cpuid_test`, `cargo clippy -p rdex -p remu64 -p remu64-protocol --all-targets -- -D warnings`, `cargo fmt --all`. Also `cargo test -p xtask` — it has a test deriving `ORACLE_STRICT_ENV` from sources and a literal-scanner; both must stay green.

- [ ] **Step 6: Report** — list every removed public item with its grep evidence, the byteorder red/green, the CPUID red/green.

---

### Task 3: A structure census for rdex — which PE directories and minidump streams are read, compared, or refused

**Files:**
- Create: `rdex/tests/structure_census.rs`
- Read (do not modify unless a refusal message needs a name): `rdex/src/pe_image.rs` (`data_directory`, `data_directory_rva`, `check_directories`, `relocate`, TLS), `rdex/src/pe_imports.rs`, `rdex/src/pe_exports.rs`, `rdex/src/pe_symbolizer.rs` (debug directory), `rdex/src/minidump_loader.rs` (which streams it consumes), `rdex/tests/pe_image_host_oracle.rs` (the sample DLL list), `remu64/tests/differential/census.rs` (house style for floors/ceilings and the printed report)

**Interfaces:**
- Consumes: `PeImage::load`, `PeImage::data_directory(index)`, `read_pe_imports`, `read_pe_delay_imports`, `read_pe_exports`, the `minidump` crate's stream enumeration (`Minidump::get_raw_stream`/`stream_types` — check the 0.27 API).
- Produces: a printed census, two floors and one zero-cap, in the ISA census's shape:

```text
PE data directories, over N sample images:
  index  name              present-in  reader               compared-by            status
  0      EXPORT            9/9         pe_exports.rs        pe_symbolizer_host_oracle  compared
  1      IMPORT            9/9         pe_imports.rs        pe_process_host_oracle     compared
  ...
  4      SECURITY          7/9         (file offset, skipped by check_directories)  —  refused-by-design
  9      TLS               3/9         pe_image.rs TlsDirectory   (none)              read, not compared
  ...
  unclassified: 0 (cap 0)
minidump streams, over M fixtures: ... same shape
```

**Why:** `docs/CLAIMS.md` says *Complete* needs a finite inventory **and** named exemptions. rdex has neither for the structures it reads; the export-forwarder bug and three cannot-fail tests landed this week in exactly that gap. This task builds the inventory; it does **not** close anything. Every row's status is one of `compared` (a `*_oracle.rs` compares it against the host), `read-not-compared` (a reader exists, no oracle), `refused-by-design` (rdex names it and refuses, e.g. `.NET`, `SECURITY`), `ignored` (present in samples, no code path reads or refuses it — this is the finding).

- [ ] **Step 1: Enumerate directories present in the sample**

Use the DLL list from `pe_image_host_oracle.rs` (read it; it is a set of `C:\Windows\System32\*.dll`). For each, `PeImage::load` and `data_directory(i)` for `i in 0..16` — but note `data_directory` hides zero-size directories; use `data_directory_rva` for index 1 and 13 and say so. Count presence per index. Gate the whole test with `#[cfg(windows)]` and the same `RDEX_REQUIRE_*` pattern as the other oracles — read `rdex/tests/pe_image_host_oracle.rs`'s `oracle_check`/`strict_mode_panics_on_skip` and copy the shape; the variable is new: `RDEX_REQUIRE_STRUCTURE_CENSUS`. **A new `RDEX_REQUIRE_*` must be added to `ORACLE_STRICT_ENV` in `xtask/src/main.rs`, and `cargo test -p xtask` has a test that derives the list from the sources and will tell you if you missed it.**

- [ ] **Step 2: Classify each index by reading the code, not by memory**

Write the classification as a `const TABLE: [(usize, &str, Reader, ComparedBy, Status); 16]` in the test, one row per index, each with the file that reads it (or `None`). For every `compared` row, name the oracle *test function*, and add a `#[test]` that greps that function name out of the named file (`include_str!`-free: read with `std::fs::read_to_string` relative to `CARGO_MANIFEST_DIR`) so a renamed or deleted oracle turns the row false — the ISA census does this for its exemptions (`no_exemption_is_dead`).

- [ ] **Step 3: The minidump half**

Find the dump fixtures the crate already has (`grep -rn "\.dmp" rdex/tests rdex/src` — `.gitattributes` marks `*.dmp binary`, so some exist; if none are checked in, the `minidump_host_oracle.rs` writes one with `MiniDumpWriteDump` — reuse that path). Enumerate stream types present; classify each: consumed by `minidump_loader.rs` (name the function), or ignored. Print the same table.

- [ ] **Step 4: Floors and the zero-cap**

```rust
/// Directories rdex reads or refuses by name. Measured 2026-09-17 by this
/// test's own printout; raise it in the commit that adds a reader.
const PE_CLASSIFIED_FLOOR: usize = <measured>;
/// Directories present in at least one sample image and classified
/// `ignored`. The number this census exists to keep at zero: a directory a
/// real DLL carries that no code path reads or refuses is a claim nobody
/// made. If it is not zero on the day this lands, write the true number
/// here and the list of indices in the doc comment, so the next reader
/// inherits a finding rather than a green run.
const PE_IGNORED_CAP: usize = <measured>;
```

Same pair for streams. The controller expects `PE_IGNORED_CAP` to be **non-zero** on the first run (bound imports, resources, exceptions/`.pdata`, load-config, COM descriptor beyond the refusal…). Do not classify something as `refused-by-design` unless `rdex` actually bails with a message naming it — grep the `bail!` text and paste it into the row.

- [ ] **Step 5: Rule 3**

Set `PE_IGNORED_CAP` one lower than measured → red; set `PE_CLASSIFIED_FLOOR` one higher → red; delete one oracle function name from the table → the grep test goes red. Quote all three, restore.

- [ ] **Step 6: Run and report**

`RDEX_REQUIRE_STRUCTURE_CENSUS=1 cargo test -p rdex --test structure_census -- --nocapture > t3.txt 2>&1; echo $?`, `cargo test -p xtask`, clippy, fmt. Report the full printed table — it is the deliverable — and the list of `ignored` rows as the finding.

---

### Task 4: Mode32 semantics the twin rule cannot see — 16-bit addressing under the `67` prefix, and the SDM's other "in 64-bit mode" families

**Files:**
- Create: `remu64/tests/differential/mode32_blind.rs`
- Modify: `remu64/tests/differential/main.rs` (add `mod mode32_blind;` in the alphabetical list ~line 605), `remu64/tests/differential/census.rs` (`MODE32_FLOOR`, `MODE32_CASE_FLOOR`, `CODE32_COVERED_FLOOR`, `CODE32_TWIN_FLOOR`, `CODE32_TWIN_FLOOR_ANY_HOST`, `CODE32_PROBED_FLOOR`, `TWIN_PROBE_EXECUTIONS_FLOOR` — whichever the census names as moved; it prints `is N, measured M`)
- Possibly modify: `remu64/src/engine/instructions/string_ops.rs`, `remu64/src/engine/instructions/misc.rs` (`XLAT`), `remu64/src/engine.rs` (address-size handling) — only if a case diverges
- Read first: `remu64/tests/differential/mode32_residue.rs` (the shape to copy: `subject32`, `Case::mode32`, `asm32`, `.faulting()`, gating on `host_supports_mode32`), `mode32_trunc.rs`, `strings.rs` (how string cases plant ESI/EDI/ECX and what `StringPlan` requires), `main.rs` `Case::string`

**Interfaces:**
- Consumes: `crate::{Case, Harness, asm32}`, `crate::mode32::host_supports_mode32`, `Case::mode32(name, bytes)`, `.faulting()`, `.pin_gpr(index, value)`, `.string(plan)` if you can reach it at Mode32 (check `run_mode32_case` handles `case.string` — it builds a `StringTally`, so yes).
- Produces: new Mode32 cases; the census floors moved; engine fixes if any, each with the divergence output quoted.

**Why:** `mode32_residue.rs` showed that a CODE32 row can be twin-covered — hardware-verified at CODE64 and probed identical in both modes — and still wrong, because the probe compares remu64 with remu64 and the SDM defines some behaviour *per mode*. FXSAVE and XSAVE were exactly that. This task hunts the rest. Two families are known before you start; the third step is a bounded search for more.

- [ ] **Step 1: `67`-prefixed string operations at bitness 32 = 16-bit addressing**

In 64-bit mode `67 A4` is `movsb` with 32-bit ESI/EDI; in 32-bit mode the same bytes mean **16-bit SI/DI** (and CX for `rep`). The `Code` is the same (`Movsb_m8_m8`), so the census cannot tell the two apart and the twin probe ran the 64-bit case's bytes. Write, for `movsb`, `movsd`, `stosb`, `stosd`, `lodsb`, `lodsd`, `scasb`, `cmpsb`, each with and without `rep`/`repe`:

```rust
// 67 F3 A4 = a16 rep movsb at bitness 32
let bytes = vec![0x67, 0xF3, 0xA4];
subject32(&bytes, name, &[Code::Movsb_m8_m8]);
```

The excursion's scratch page sits below 4 GiB but above 64 KiB, so a 16-bit SI/DI can never reach it: every a16 string op **faults on both engines** on the first byte. That is the comparison — `Case::mode32(name, bytes).pin_gpr(RCX_INDEX, 1).faulting()` — the same shape `mode32_trunc.rs` uses for the 16-bit branches, and it pins the thing that matters: that remu64 truncates SI/DI to 16 bits under `67` in this mode rather than using the full ESI/EDI and *succeeding*. If remu64 succeeds where the host faults, that is the bug this step exists to find; fix it in `string_ops.rs`'s address-size handling and quote the divergence.

Also `xlatb` under `67` (`67 D7`: `AL = [BX + AL]` in 32-bit mode) — `Case::mode32(...).pin_gpr(RBX_INDEX, 0).faulting()`.

- [ ] **Step 2: `VZEROUPPER` / `VZEROALL` scope**

SDM: in 32-bit mode they touch YMM0–7 only. remu64 holds 16 YMM registers in every mode, and the Mode32 excursion cannot observe YMM8–15 — so a *hardware* comparison cannot see this one. Do not write an oracle case that cannot fail. Instead: read `execute_vzeroupper`/`execute_vzeroall`, and if they zero 8–15 in Mode32, add a **hand-written** test in `remu64/tests/` that runs each at `EngineMode::Mode32` with YMM8–15 pre-set and asserts they are untouched, citing SDM Vol. 2C `VZEROUPPER` ("In 32-bit mode, … YMM8–YMM15 are not modified"). If they already skip 8–15, add the same test anyway (it is the pin) and say so.

- [ ] **Step 3: The bounded search for more**

For each `Code` that is `CODE32 … Executes` in `remu64/tests/isa_surface.expected` and is twin-covered (the gap file lists them under their own heading — run `cargo test -p remu64 --test differential census -- --nocapture` and read the path it prints), ask iced: `code.op_code().mode32() && code.op_code().mode64()` is true for all of them by construction, so that does not discriminate. What does: `Instruction::memory_size()` / operand kinds that involve **implicit** registers (`OpKind::MemorySegSI/ESI`, `MemoryESDI`, `MemorySegDI`, `MemorySegRSI`…) or `Register::None` with `has_op_mask()`… Simpler and honest: `grep -n "64-bit mode" remu64/src/engine/instructions/*.rs` and `grep -n "Mode64\b" remu64/src/engine/instructions/*.rs` — every handler that already branches on the mode is a family the author knew differs; every family the SDM says differs and that does **not** branch is your list. Spend at most the search on: `PUSH`/`POP` of segment registers (done), `IRET` (done), `SYSCALL` (refused), `MOVSXD` (no twin), `LEA` with 16-bit operand, `JMP/CALL rm16` (done), `ENTER`/`LEAVE` (probed), `PUSHF/POPF` (check the flag mask in Mode32: `POPFD` at CPL 3 must not change IOPL or IF; write a Mode32 case with those bits set in the popped word and compare — the host is at CPL 3), `LAHF/SAHF` (same), `BSWAP r16` (exempt), `CMPXCHG8B` (same), `MASKMOV` (no MMX). Write a Mode32 case for every family you conclude differs; write one sentence in the module header for every family you conclude does not, with the reason.

- [ ] **Step 4: Run under strict, move floors, rule 3**

`REMU64_REQUIRE_MODE32=1 cargo test -p remu64 --test differential mode32_blind -- --nocapture > t4.txt 2>&1; echo $?`. Then the census: `cargo test -p remu64 --test differential census -- --nocapture > t4-census.txt 2>&1` and move every floor it names as `is N, measured M` to M, with a paragraph in the house style. Rule 3 for a faulting case: change `.faulting()` to nothing on one a16 case — `finish()` must report "faulted without declaring it"; quote it. For an engine fix: quote the divergence before the fix and the green after.

- [ ] **Step 5: `cargo test -p remu64` (all binaries) and report**

`cargo test -p remu64 > t4-all.txt 2>&1; echo $?` — a hand-written string-ops test may pin the old behaviour; if one goes red, invert its assertion with the SDM citation rather than deleting it. Clippy, fmt, report.

---

### Task 5: The memory shape of the VEX shifts — the twenty rows with a known live defect

**Files:**
- Modify: `remu64/src/engine/instructions/avx_arithmetic.rs` or wherever `execute_vex_shift` lives (`grep -rn "fn execute_vex_shift" remu64/src`) 
- Modify: `remu64/tests/differential/vex_vector_forms.rs` (add memory-source forms) **or** create `remu64/tests/differential/vex_shift_mem.rs` + `mod` line in `main.rs`
- Modify: `remu64/tests/differential/census.rs` (floors the census names)
- Read first: `remu64/tests/differential/evex_forms.rs::build_mem_source` and `run_mem_slice` (an existing memory-source roster — copy its shape), `remu64/tests/shape_equivalence.rs` (why the row is "at risk": find the skip class the VEX shifts fall into and quote it in your report)

**Interfaces:**
- Consumes: `Case::new(name, bytes).wide()`, `.from_memory()` (plants the drawn XMM pair at `X87_SRC_A`/`X87_SRC_B` — see `Case::from_memory` in `main.rs` ~line 2130), `crate::avx::host_has_avx`, `X87_SRC_A`.
- Produces: oracle cases whose blob is `vpsllw xmm0, xmm1, [rsp+X87_SRC_A]` (and `vpsrlw`, `vpsraw`, `vpslld`, `vpsrld`, `vpsrad`, `vpsllq`, `vpsrlq`, at xmm and ymm widths — that is 16; the other four of the twenty are whatever `grep -n "op_register(1)" <file>` reaches; list them from the code, not from this sentence).

**Why:** the roadmap memory names this defect: `execute_vex_shift` reads its count operand with `convert_register(inst.op_register(1))`, which is `Register::None` when operand 1 is memory, so `VPSLLW xmm, xmm, m128` shifts by a value that is not the operand. `isa_surface` probes one canonical shape per `Code` and picks the register, so the row reads `Executes`; the twin probe inherits the same shape. Only a case whose blob *is* the memory form can see it.

- [ ] **Step 1: Confirm the defect by reading, then by running**

Read `execute_vex_shift`. Quote the line. Build one case:

```rust
Case::new(
    "vpsllw xmm0, xmm1, [rsp+src]",
    asm(|a| a.vpsllw(xmm0, xmm1, xmmword_ptr(rsp + X87_SRC_A))),
)
.from_memory()
.wide()
```

and run it alone through a `Harness`. Expected before the fix: a divergence naming `xmm0`. Quote it. If it does **not** diverge, stop and report — the memory says it is live, and a green run is the finding that matters.

- [ ] **Step 2: Fix**

The count operand for these forms is the low 64 bits of the 128-bit memory operand (SDM: "the count is specified by the low 64 bits of the source operand"; a count > 15/31/63 zeroes the destination). Read the operand through the engine's memory-operand path (`self.read_memory_128(self.calculate_memory_address(inst, 1)?)` or the helper the neighbouring handlers use — match the file's idiom) when `inst.op_kind(1) == OpKind::Memory`, else the register path as today.

- [ ] **Step 3: The roster**

One `Form` per row for all shift mnemonics × {xmm, ymm} × memory source, gated on `host_has_avx` (ymm forms need AVX2 — check what `vex_vector_forms.rs` gates on and copy). Every case `.from_memory().wide()`. Assert the roster length equals the number of rows you listed from the code in Step 1's grep, so a row added to the handler without a case makes the test red.

- [ ] **Step 4: Census and shape_equivalence**

Run the census; it prints new covered counts only if these rows were not covered before — they *were* (register shape), so the covered floors may not move; what moves is `CODE64_SOLO_FLOOR` if any of these was sequence-only, and the "memory-shape at risk" number if `shape_equivalence.rs` prints one — run `cargo test -p remu64 --test shape_equivalence -- --nocapture > t5-shape.txt 2>&1` before and after and diff the printed counts. Move whatever moved, with the paragraph.

- [ ] **Step 5: Rule 3 and report**

Re-inject the original `convert_register(inst.op_register(1))` line, run the roster, expect every memory form red, restore, quote. `cargo test -p remu64` all binaries, clippy, fmt. Report the before/after `shape_equivalence` counts verbatim.

---

## Controller checklist (not delegated)

- [ ] Before wave A: `git push` of `1cbb79b` so worktrees and origin agree; `date -r` on any worktree `target/` before touching it.
- [ ] Wave A = Task 1, Task 2, Task 3 in parallel worktrees (`isolation: "worktree"`, model default). Task 3 is read-heavy and can pair with an implementer; Tasks 1 and 2 both build `remu64`/`rdex` — they are in separate worktrees, so fine.
- [ ] Per task on return: read the report; `git -C <wt> diff > taskN.patch`; copy untracked files; `git apply -3`; re-run **a different rule-3 probe than the agent used** (a neighbouring constant, a different mutator); run the crate's tests; commit with the agent's evidence quoted.
- [ ] After Task 1 is merged and **nothing else is building**: `cargo xtask bench` (nine passes; the harness refuses a busy host — check `Get-Process` rates first, kill any stray `python -`); write the new `absolute:`/`ratio:` lines and `engine-digest:` into `perf.recorded` with the measurement, or re-digest with a `note:` if the ratios moved inside their bands.
- [ ] Wave B = Task 4, Task 5 in parallel worktrees. Both need `REMU64_REQUIRE_MODE32`/AVX on this host; both are the same binary (`differential`) — separate worktrees, separate `target/`.
- [ ] After wave B: census floors reconciled on the merged tree (the two waves each moved floors independently; the merge may need the sum), `cargo xtask gate` on the merged tree, quote its final line, push (the hook re-runs the gate; that is the count that counts).
- [ ] Whole-branch review: one reviewer subagent over `git diff 1cbb79b..HEAD` with the six rules, looking for claims a later commit falsified.
- [ ] Docs: `DOREALIZATSIYA.md` journal entry, `docs/plans/hardening.md` (a new H7 row: "twin-covered quality" and the rdex structure census), memory update.
