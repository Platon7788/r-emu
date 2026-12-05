# Plan: C++ class recovery beyond RTTI (rdex)

Status: approved by the owner on 2026-09-29 ("да оформи ... максимально качественно").
Method: the reframing-hard-problems skill (Full tier). The analysis is summarised at the end of this plan.

## Goal and invariant
rdex should recover C++ object facts from a binary or a dump and measure them against ground truth: classes, vtables, hierarchy, virtual call targets, object layout and slot prototypes. The target is to beat IDA and Ghidra on measured precision and recall.

These properties must hold throughout:
- **No silent wrong fact.** Every fact carries its evidence and a tier: `Proven`, `Inferred` or `Candidate`. Each tier is measured separately.
- **Bounded cost.** Work is linear in image size plus evidence count. Every loop is budgeted and cancellable, and hostile input is covered by the fuzz oracle.
- **Deterministic output.**
- **Facade types** are rdex-owned and `#[non_exhaustive]`. Every change is declared in the HANDOFF.

## What exists (2026-09-29)
- `rdex/src/rtti/`: MSVC, Itanium and Rust RTTI. It recovers `Class`, `ClassHierarchy` (`BaseRef`, `BaseOffset`, virtual bases), `VTable` (`Slot`, `SlotKind`, `VTableEnd`) and the Itanium VTT.
- `pointer_tables/com.rs`: COM tables.
- The function map names `Class::vftable[n]`.
- `pe_cxx_eh.rs`: C++ exception-handling data.
- DEMANGLE-SIG (FACTS 13): `msvc_structured` prototypes and the `key_bytes` canonical key.

Consumer: VectRE stage CS (class recovery and function summaries).

## Sources of evidence, artifacts first
The ranking below puts first the sources where the binary already states the answer, and puts heuristics last.

| Source | What it knows | Tier |
|---|---|---|
| PDB (when present) | Everything. Also the measurement oracle. | Proven |
| RTTI (MSVC, Itanium, Rust) | Class names, hierarchy, vtable heads | Proven (exists today) |
| C++ EH `ThrowInfo` / `CatchableTypeArray` | Hierarchy of thrown types, and their `TypeDescriptor`s even under `/GR-` | Proven |
| Exported or public mangled names (`??_7…@6B@`, member functions) plus DEMANGLE-SIG | vtable symbols, method prototypes, `this` class | Proven |
| Control Flow Guard `GuardCFFunctionTable` | The set of every valid indirect-call target, which filters vtable slots | Candidate filter |
| XFG hashes (eXtended Flow Guard), where present | Prototype-equivalence hashes at call sites and targets, which link virtual calls to compatible slots | Inferred |
| Base relocations | Every absolute pointer, so vtable candidates are relocated pointer runs in `.rdata` | Candidate |
| Constructor and destructor code: vptr writes `mov [this+k], vtable` | The class-to-vtable binding without RTTI, and embedded or base subobject offsets | Inferred |
| Emulation of a constructor on remu64 | vptr writes in obfuscated or indirect code | Inferred (observed) |
| **Minidump heap and stack objects** (our specialty) | Live objects: vptr census, the concrete types really used, and runtime virtual-call targets | Proven for the process (observed) |
| **Engine reflection**, versioned per engine generation. The owner's target is **UE2.x (x86)**: `IMPLEMENT_CLASS` / `autoclass<Name>` registrations, `GNames` (`TArray<FNameEntry*>`), `GObjObjects` (`TArray<UObject*>`), `GNatives` / `IMPLEMENT_FUNCTION`, `UClass::ClassConstructor` and `PropertiesSize`. UE4/5 would instead use `GUObjectArray`, `FNamePool` and `UECodeGen_Private`. | Class names, hierarchy, sizes and native functions that the engine registers about itself | Proven for the process. Added 2026-09-29 as knowledge pack P1b |
| **Exported C++ members** (UE2 modules export them by name) + DEMANGLE-SIG | `this` class, member kind, prototypes and vtable symbols, with no RTTI and no EH | Proven |

## Hidden states to keep distinct
- **vtable end:** known (RTTI COL, next head, CFG) or unknown.
- **slot contents:** a function, the `_purecall` stub, a thunk (adjustor or vtordisp), an import, zero, or not a valid target.
- **shared vtables:** vtables merged by identical-COMDAT folding (ICF), so one vtable belongs to several classes. This state is ambiguous and must be reported, never resolved by picking one.
- **call resolution:** exact target, candidate set with a size, or unknown.
- **field access:** read, write or both; type known, width-only or unknown.
- **dump object:** live, or stale memory with the pattern of a freed object. Stale objects are reported, never counted.

## Targets and the boundary with VectRE (agreed with VectRE on 2026-09-29)

**Targets.** The owner's main targets are **Unreal Engine 2.x** (UE2/UE2.5 era), **x86 dumps built with `/GR-`**. `<local-signature-corpus>` is not a target location: it holds VectRE's sigcorpus data and must not be censused. RTTI is absent there; for example, Engine.dll carries a `.ncg0` section. So the RTTI-less path (EH `ThrowInfo`, constructor vptr writes, the dump heap, engine reflection) carries the most weight. **Corrected by P0's own measurement:** AdenLand's Core, Engine, NWindow and Window carry RTTI on every vftable (772/772). P2 then found 2,600 vtables in NWindow.dll that carry no RTTI, beside 1,157 that do. So both paths carry weight on the owner's targets. Images that are fully RTTI-less (msxml6, Xaml) are the other targets. Both MiniDumpNormal and full-memory dumps occur, and P0 counts how many of each.

**Second instance (owner, 2026-10-01): L2Reborn.**
- **Files:**
  - `<local-wow64-dump>`: a full-memory WOW64 x86 dump, 166 modules, 124 threads, 99.8% of committed memory captured.
  - The module dumps `L2.bin_dump_30-09-2026_*` in the same folder.
- **Rules:** the same as AdenLand. Read-only, counts only, no data or addresses committed, the file held open only briefly.
- **Use:** a second UE2.5 build to check that results hold across builds, and a cross-version identity test (kit K7).
- **The dumper's defects** are in that folder's `rdex-dump-quality-report.md`. Two matter here: the module dumps zero `BASERELOC`, which takes away relocations that P2 relies on, and their heap cap drops regions. So P2 and P7 measure on the `.dmp`, not on the module dumps.

**One dataflow engine.** VectRE owns SSA, frames, High IR and the function summaries of its CS stage, including the `this` parameter. rdex does not build a second, competing engine.
- **P2 (vptr-write detection):** light dataflow on `this` stays inside rdex. It is local and pattern-shaped.
- **P4 is a query rdex answers:**
  - Input: a slot index; a static class or a set of classes; optionally the call site's XFG hash.
  - Output: a candidate set, with a tier and a proof for each candidate.
  - VectRE supplies the static type from its dataflow and consumes the answer in its decompiler and call graph.
  - rdex's own light dataflow stays in place as the fallback, and as the oracle on the witness corpus. When the two answers disagree, that is a finding.
- **P5 split:**
  - rdex gives the object size (from `operator new` and the constructor's extent) and the slot prototypes (P6, `key_bytes`).
  - VectRE derives field offsets and types from its IR. It may hand the accesses it observed back to rdex's evaluation for validation against PDB truth.

## Phases
Each phase is its own task: brief, reviews, gate, push, VectRE row. Each phase must show measured gain on the P0 harness before it merges.

### P0 CLASS-EVAL: the measurement harness (first; nothing else starts without it)
- **Corpus.**
  - (a) The PDBs with types on this host (`<local-symbol-store>`: mfc140u x64/x86, msvcp140, msxml6, Windows.UI.Xaml) and the FuncPEval corpus.
  - (b) A **compiler-witness corpus**: a C++ test suite in the repository, covering single, multiple and virtual inheritance, pure virtuals, templates, ICF-prone identical classes, COM-style interfaces, `final`, and devirtualizable calls. It is compiled locally with cl.exe **both `/GR` and `/GR-`**, with full PDB, at x86 and x64, at `/Od` and `/O2`. The result is labelled RTTI-less binaries with exact truth. This is the same method as `demangle-witness`.
- **Truth extraction from PDB:** `LF_CLASS`/`LF_STRUCTURE`, `LF_VTSHAPE`, `LF_VFUNCTAB`, `LF_BCLASS`/`LF_VBCLASS`, `LF_MEMBER` (offsets and types), `LF_MFUNCTION`/`LF_ONEMETHOD` (virtual slots and prototypes), and `??_7` vtable publics.
- **Metrics, each reported as precision and recall per tier:**
  - vtables found;
  - class-to-vtable binding;
  - hierarchy edges;
  - slot to function;
  - slot prototype;
  - field offsets and widths;
  - virtual call sites, measured as exact resolution rate, mean candidate-set size, and the containment of the true target in the set. Call-site truth comes from the witness corpus, where source-level call sites are known.
- **Command:** `cargo xtask class-eval`, run off-line, with dated figures in `rdex/tests/class_eval.recorded`. A pinned small witness sample is replayed in the gate.
- **Baseline:** today's rdex, on every metric.
- **Tool comparison:** if Ghidra, with its RecoverClassesFromRTTI script, can be run headless on this host, run it on the same corpus. OOAnalyzer figures are quoted only as published, labelled unmeasured.

### P1 EVIDENCE: ingest the artifacts that already know the answer
- EH `ThrowInfo` / `CatchableTypeArray` gives hierarchy edges without RTTI.
- The CFG function table becomes a slot-validity filter.
- XFG hashes are parsed where present and bucketed by prototype.
- Mangled vtable and method symbols from exports and publics are routed through DEMANGLE-SIG.
- The output is one **evidence graph**: facts with sources and tiers, bounded in size.
- **P1b, engine reflection.** A knowledge pack **versioned per engine generation** (UE2, UE3, UE4/5), off by default, and measured on the owner's real dumps.
  - **UE2 first**, because it is the owner's target: `autoclass<Name>` registration symbols; `GNames`, `GObjObjects` and `GNatives` in dumps; `UClass` sizes and constructors.
  - UE3 and UE4/5 follow only when a target needs them.
  - The dump location and the game or engine version come from the owner, through VectRE.

### P2 RTTI-LESS vtables and bindings
- **vptr-write detection:** a static pass over decoded code, with light dataflow on the `this` register (rcx/ecx, or thiscall/stack on x86). Stores of relocated `.rdata` pointer-run heads to `[this+k]` are the target.
- **Emulator fallback** for constructors the static pass cannot read. This is bounded by step budget.
- **vtable extents:** a relocated run, cut at the next referenced head, filtered by CFG, and cross-checked against the RTTI COL where it exists.
- **ICF-shared vtables:** reported as shared, never assigned to one class.

### P3 HIERARCHY solver (RTTI-less)
- A **deterministic, bounded fixpoint solver in Rust**. This is the datalog-style reasoning of OOAnalyzer, without Prolog and without its runtime.
- Rules:
  - a constructor calls a base constructor on the same or offset `this`;
  - vtable prefix and slot inheritance;
  - destructor chains;
  - embedded subobject offsets;
  - EH catchable-type edges.
- Every derived fact carries its proof chain, meaning the rule IDs and the evidence it used, so VectRE can show why.
- Contradictions are reported, not resolved silently.

### P4 VIRTUAL-CALL resolution (devirtualization)
- **Pattern:** `call [reg+off]` where `reg` was loaded from `[obj]`, giving slot = off / pointer-size.
- **Candidates:** that slot in every vtable of every class compatible with the static type of `obj`. The static type comes from the containing method's `this` class, a prototype, or dataflow.
- **Narrowing:** by the XFG hash, by CFG validity and by `final`.
- **Runtime evidence:** the dump vptr census and emulation give the targets actually taken, and are reported as observed, not proven for all runs.
- **Output:** call-graph edges with a tier and a candidate-set size. These feed the function map and VectRE's call graph.

### P5 LAYOUT
- `this`-relative accesses per method, merged over the hierarchy. The size comes from `operator new(size)` at constructor call sites.
- Member types come from the prototypes of calls that receive a member, and from stores of known vtables (embedded objects).
- Report width-only where the type is unknown. Never guess a type.

### P6 SLOT PROTOTYPES
- Take prototypes from known mangled names (exports, publics, DEMANGLE-SIG). Propagate them down the overrides of a slot, checked for `key_bytes` equality and XFG-hash consistency.
- Conflicts are reported.

### P7 OBJECTS: the live-object census of a dump (owner, 2026-10-01)
- **What.** Every heap or stack word in a dump that equals a known vtable head (RTTI, P2 RTTI-less, exports) is an object of that class. Its address is the word minus the vfptr offset `k`. One pass over the dump's memory with a hash lookup; no per-object search.
- **Output, per class:**
  - the instances (address, heap block, block size) and their count;
  - the object graph: a field that points at another found object is a typed pointer field, which feeds P5;
  - `Tier::Observed` evidence for P4: the classes actually alive behind a slot in this process.
- **States kept distinct:**
  - an object in an allocated heap block;
  - a stale vptr in a freed block;
  - a vtable pointer stored as data, not as an object header (it is not at a block start or at a legal base offset);
  - a word in memory the dump does not carry (MiniDumpNormal).
  Heap-block state comes from the heap's own metadata (NT heap / segment heap / LFH), read through rdex, never guessed.
- **General, not game-specific.** MSVC and Itanium C++ (vptr at 0 and at base offsets), Delphi (the VMT at offset 0), .NET (the MethodTable at offset 0). The UE2 pack (P1b, `GObjObjects`) is the cross-check: the engine's own object list is truth for its classes.
- **Measure:** against PDB truth on witness processes (a dumped run of the class witness with a known object set), then on the AdenLand dump as counts only.
- **After** P2 and P4 land; it needs P2's vtable heads.

### Class catalogue (cross-cutting, the "collect and sort classes" view)
Every phase above feeds one per-module catalogue of classes, each keyed by content (`ClassKey::key_bytes`, never an address):
- **Identity:** an RTTI name, or a name from `??_7` exports and mangled constructors, or a synthetic name for a vtable with no name (`vtable_<content hash>`).
- **Hierarchy:** RTTI base arrays, or P3's solver; each edge carries its tier and proof.
- **Grouping:** by namespace and by template (from the structured demangled name), by hierarchy tree, by module, by ICF-shared group.
- **Ranking:** by live-instance count (P7), by size (P5), by number of virtual slots, by number of callers.
- **Non-polymorphic classes** (no vtable) appear only through their mangled member functions and P5 layouts; they are listed with that weaker evidence, never invented.

## Engineering bar for every phase
- **Tests:** red-first tests; a proptest over synthetic evidence graphs (plain data, no crafted hostile binaries); mutation sweep; fuzz-target coverage of new readers, with the oracle held to linear bounds; cancel probes in long passes.
- **Performance:** a bench against today's `recover_types` on large real DLLs, in one build with interleaved runs. Budget: evidence graph plus solver at most 2× current type recovery. If it goes over, that is a finding.
- **API:** facade additions declared, with HANDOFF rows and a keying note: class and vtable identity uses content keys (RTTI name or `key_bytes` or a vtable content hash), never addresses alone.
- **Reframing:** every phase brief carries a REQUIRED reframing section.

## Order and falsifier
**Order:** P0, then P1, then (P2 ∥ P6), then P3, then P4, then P5. P7 (objects) follows P2 and P4 and feeds P5.

**Reorder rule.** If P0 shows that RTTI covers more than 95% of the classes in VectRE's real targets (<local-signature-corpus>), and RTTI-less binaries are rare there, move P4 (devirtualization) ahead of P2/P3. Its value does not depend on RTTI.

**Kill rule.** If a phase cannot beat the baseline on its metric by more than measurement noise, it does not merge.

## Unchecked (verify in P0)
- **XFG:** which corpus binaries carry XFG hashes. It is rare outside Windows 11 system binaries built with `/guard:xfg`.
- **Ghidra:** whether headless Ghidra is installed on this host.
- **OOAnalyzer:** its published precision and recall, which must be read from the paper and not quoted from memory.
- **PDB truth for call sites:** PDB has none, so the witness corpus is the only exact call-site truth.
- **Dump heap census:** its value depends on whether VectRE's dumps are MiniDumpWithFullMemory. MiniDumpNormal dumps carry little heap.

## Reframing summary (the skill's Layer 1 to 3)

**Verdict:** an artifacts-first evidence graph, plus a tiered deterministic solver, measured against PDB and a `/GR`/`/GR-` compiler-witness corpus. **What would overturn it:** P0 showing that the heuristic tiers add no measured recall over RTTI plus EH on real targets.

The candidates, compared:
- (a) **Heuristics first**, in the IDA ClassInformer and plugin style: faster to start, but unmeasured and with silent wrong facts. It fails the no-silent-wrong-fact gate.
- (b) **OOAnalyzer-style Prolog reasoning:** best known recall without RTTI, but it runs for hours and has no tiers. We adopt its rules inside a bounded solver (P3).
- (c) **Emulation-only discovery:** exact where it runs, but its coverage is limited to reachable code. It becomes a fallback (P2) and an observed tier (P4).
- (d) **The winner: artifacts first, then a graph, then a solver, with tiers.** It uses a property of the problem that the known tools ignore: the binary already encodes much of the answer in EH, CFG, XFG and relocations, and a dump holds live objects.
- (e) **Leave it all to VectRE:** refused. These facts need an oracle and must be deterministic and bounded, which is rdex's job. VectRE presents them.

Also: sources RTTI, PDB, EH, CFG, XFG, relocations, constructor code, emulation and dump heap are served; the COM TLB is deferred to after P6; the consumers are VectRE CS, the function map, the call graph, sigdb and the emulator; the states (shared vtable, unknown end, stale dump object, candidate set) are all served as distinct values | Frame change: "move truth to runtime" via the dump object census and emulation: kept, as the observed tier in P2 and P4.
