# Plan: the full program-model kit (rdex), beyond class recovery

Status: **proposed 2026-10-01** (owner asked for "the full combat kit": objects, classes, vtables, functions and whatever else is missing). It extends `2026-09-29-class-recovery.md` (P0–P7 and the class catalogue). Derived with the `reframing-hard-problems` skill, Full tier; the ranking below is **provisional** until the pilot named under "Falsifier" runs.

## Verdict
**Build one program model, fed by artifact readers first and inference second, with the dump as the second truth.** Every fact (function, prototype, type, vtable, global, object, string, edge) is content-keyed, tiered (Proven / Inferred / Candidate / Observed) and carries its proof, as `rtti::evidence` already does for P4. The missing pieces, in order of value per cost for the owner's targets (UE2.5 x86 modules and full-memory WOW64 dumps: AdenLand, L2Reborn) and for VectRE. **Correction (VectRE, 2026-10-01):** these targets are *not* `/GR-`. P0 found RTTI on every vftable of AdenLand's Core, Engine, NWindow and Window (772/772). The RTTI-less path still matters beside it: P2 found 2,600 vtables in NWindow.dll that carry no RTTI, next to 1,157 that do. It matters most for msxml6 and Xaml. The ranking below rests on the dump and on artifacts, not on `/GR-`.

| # | Piece | Why it is missing today | Side |
|---|---|---|---|
| K1 | **Dump heap walker**: NT heap (front-end LFH, back-end), segment heap, CRT debug-heap headers; x86, x64, WOW64 in one dump; block start, size, allocated or free | P7 needs block state to keep a live object apart from a stale vptr in a freed block; `winapi/heap.rs` is the emulated heap, not a reader of a captured one | rdex |
| K2 | **P7 objects** with stacks and globals folded in: heap words, thread-stack words, `.data` words that equal a vtable head | Owner request 2026-10-01; the dump is our specialty and no public tool joins a dump census to static class recovery with proofs | rdex |
| K2-UNWIND | **Stack witness #4: unwind each thread to its start** (x64, `.pdata`, full context from the dump). The walk must end at the thread's start frames (`BaseThreadInitThunk` → `RtlUserThreadStart`, or the WOW64 equivalents). It recovers each frame's nonvolatile registers. x86 has no `.pdata`, so there witnesses 1–3 stay: TEB limits, the MemoryInfoList reservation, and the ThreadList stack descriptor. | Closes two K2 tails. A forged or lowered `StackBase` is caught because the walk stops short of the thread start; a consistent forgery would have to rewrite the stack contents too. A register holder of `this` (M-1, today always unknown) can decide when the unwind proves frame F's value. A disagreement is a named reason in the completeness certificate, never a silent fix (owner 2026-10-05). | rdex |
| K3 | **Global objects and the data map**: CRT dynamic-initializer tables (`__xc_a..__xc_z`, `__xi_a..__xi_z`), `atexit` registrations, TLS callbacks, and a per-item map of `.data`/`.rdata` (vtable, pointer table, string, import pointer, typed global, unknown with its width) | The function map has no data sibling; every initializer constructs a global, so its vptr store names the global's class for free | rdex |
| K4 | **More class-truth artifacts, by sample availability**: MFC `CRuntimeClass` (name, size, base chain) and message maps; COM type libraries in resources (interfaces and method prototypes) and IID/CLSID tables (extending `pointer_tables/com.rs`); Delphi VMT (name, size, parent, virtual and published methods, published fields); Qt meta-objects; the UE2 pack (P1b) | Each states the class, its size or its prototypes outright, which inference can only approach | rdex |
| K5 | **Layout packs and a typed dump reader**: MSVC STL (`std::string`, `vector`, `map`, `list`, `unordered_map`, `shared_ptr`, per toolset version), UE2 (`TArray`, `FString`, `FName`, `UObject` header) | Objects found by K2 get their containers walked and typed, the way natvis does for WinDbg, but checked against the bytes | rdex reads; VectRE recognises the library code (sigdb) |
| K6 | **Prototypes for every function, from artifacts**: mangled names (DEMANGLE-SIG), the API database for imports, x86 `ret imm16` stack-argument size, unwind data, .NET signatures, COM typelibs | P6 covers virtual slots only; dataflow inference stays VectRE's | rdex artifacts; VectRE dataflow |
| K7 | **Cross-version identity**: content keys for functions, classes (`ClassKey::key_bytes`) and globals, so names and types carry over to the next client patch. **One function key, not two** (agreed with VectRE 2026-10-01). Before K7 starts, rdex's `function_map/fingerprint.rs` is measured against VectRE's FID-1 (`vect_analysis::fingerprint`, shallow + deep, SHA-256) on VectRE's pair list, using `cargo xtask measure function_identity`. If rdex's facade key reproduces FID-1's numbers (shallow 70% / deep 54% identical across 300 version pairs, 0 collisions), VectRE switches to it. Otherwise rdex adopts FID-1's masking rules. | Game targets are patched often; re-reversing each build is the cost this removes | rdex owns the key and the matching; VectRE carries annotations |
| K8 | **Code outside modules in dumps**: executable private memory (unpacked code, JIT, trampolines) mapped as functions with a "no module" provenance | Protected or unpacked code lives there; today the function map is per module | rdex |
| K9 | **Symbol-server PDB as a fact source** for modules whose PDB is public (system DLLs in the dump), never for the target itself | Truth for free where it exists; verify what the `pdb` feature already fetches before building anything | rdex |
| K10 | **Export**: C++ headers of recovered classes, a PDB or a script for other debuggers | Lets the owner use the model in WinDbg or x64dbg; lowest value per cost now | VectRE first |

**Quality infrastructure, for every piece:** the class-eval harness grows one truth per fact kind: a dumped run of the class witness with a known object set for K1–K2, the witness's PDB for K3 and K6, two builds of the witness for K7. rdex's own facts (the dump census, the heap walk) get a content-keyed cache, because the AdenLand dump is 1.33 GB and is reopened often. **The cache stays internal and is invisible in the facade** (agreed with VectRE): VectRE caches its own analysis, so the two caches never have to agree on invalidation. **Facade shapes go to VectRE for sign-off before implementation**, as with P4: K3's data map (VectRE's listing batch LST shows typed globals instead of `dword_X`) and K8's no-module functions (a pseudo-module in VectRE's Functions view and in discovery). Each piece also meets the class-recovery engineering bar.

**DUMP-CORPUS (owner, 2026-10-02): a dump matrix with known truth, after K1, before K2.**

**Axes.**
- **Process:**
  - our witnesses, x64 and WOW64 x86, with full PDBs;
  - real installs on this host, counts only:
    - Notepad++ x64;
    - 7-Zip x64;
    - Windows 11 Notepad and Calculator (the segment heap);
    - UT2004 at `E:\UnrealTournament2004`. Its `System` is the OldUnreal 64-bit build: Core, Engine, UT2004 and 23 more modules are x64, plus 10 legacy x86 modules. That gives the same UE2.5 generation as L2 at the other width. Its 35 `.u` packages state the engine's classes, which is the truth for the UE2 pack (P1b).
- **Writer:**
  - `MiniDumpWriteDump` with the flag variants Normal, WithFullMemory, PrivateReadWrite and FilterMemory;
  - cdb `.dump /ma` and `/mf`, installed at `C:\Program Files (x86)\Windows Kits\10\Debuggers\{x64,x86}`;
  - the owner's Vex0r. **It is run by hand, by the owner, only when asked.** The harness parks a witness at its dump point and prints its PID and a target folder, then waits. The owner takes a Vex0r state dump of that PID into the folder. The harness then dumps the same frozen process with the standard writers and diffs all of them;
  - 32-bit and 64-bit writers for WOW64.
- **Moment:** two dumps a second apart, as a stability check.

**Truth, three tiers.**
1. The witness's own `HeapWalk` and object list, taken at the dump point. This is exact.
2. cdb `!heap` with Microsoft symbols, run on **any** dump, including the real installs and the owner's L2 dumps. This is an independent implementation, used as a differential.
3. Writer-against-writer diffs of the same process at the same moment. They show what each writer drops, which is the dumper oracle for Vex0r.

**Storage.** The dumps live outside the repository. Only a manifest is committed: each dump's hash, writer, flags and process, and a sidecar truth file.

**Order (provisional):** finish P2 and P4 and merge them, then K1 → K2 (with K3's global objects), then K3's data map, then K2-UNWIND (added 2026-10-05 after K2 closed: stack witness #4, it reorders nothing), then K5, then K4 (as samples arrive), then K6, then K7. K8 goes up the list if the AdenLand census shows significant executable private memory, and K9 goes up if its check finds the feature already fetches. P3, P5 and P6 from the class plan interleave as their inputs land: K2 feeds P5, and K6 feeds P6.

## Reference fixed before ranking
- **Oracle:** PDB truth (the witness, Microsoft DLLs), the engine's own reflection (UE2 `GObjObjects`, `FName::Names`), and, for objects, a witness process dumped at a known point.
- **Inputs:**
  - Real: AdenLand `Engine.dll`/`Core.dll`/`NWindow.dll`, `child_overlay.dmp`, mfc140u, msxml6.
  - Edge: MiniDumpNormal (no heap), WOW64 dumps, empty and partial heaps.
  - Hostile: corrupt heap metadata, cyclic free lists, vptr-like data words, packed images.
- **Gates:**
  - No fabricated fact: anything without an artifact or proof stays at most Candidate.
  - Every state is distinct (see below).
  - Hostile input costs time linear in its size, cancellably.
- **Ranking:** value to the owner's targets, then to VectRE, then cost.

## States kept distinct
- **Memory:** present, absent from the dump, unreadable.
- **Objects:** an allocated block, a freed block with a stale vptr, a vptr word stored as data.
- **Heap metadata:** proven by the heap's own metadata, or inferred from alignment.
- **Modules:** module code, or code outside any module.
- **PDBs:** one whose GUID and age match the image, or a stale one.
- **Identity:** the same class across builds (by key), or the same address.
- **Facts:** proven, inferred, candidate, observed.
- **Dump shape:** a full-memory dump, or MiniDumpNormal.

## Losers and why
- **"Port OOAnalyzer/Ghidra scripts":** it fails the no-fabrication gate. Their outputs carry no per-fact proof, and Prolog/Java runtimes are out of scope.
- **"Do it all in VectRE":** it fails the boundary agreed on 2026-09-29. Artifact and dump readers belong to rdex, and VectRE would have to duplicate rdex's hostile-input hardening.
- **"A .NET heap walk (SOS-like)":** deferred. It needs the CLR's private data-access layer, and no current target is .NET. It returns when a .NET dump target exists.

## Falsifier
A pilot of K1 on `child_overlay.dmp`, counts only, would overturn the order: if most vptr words found by the P0 census sit in freed blocks, or if the dump's heaps are not walkable from their metadata, then K2's value drops, and K3 (data map) and K6 (prototypes) move ahead.

## Unchecked
- The heap front ends in use in the AdenLand process (NT heap with LFH is expected for an x86 game of that era; the segment heap is not).
- Whether rdex's `pdb` feature already downloads from a symbol server.
- Delphi, Qt and MFC samples the owner may supply.
- Whether `GObjObjects` is readable in this dump.
- Which STL toolset version each module was built with. It is read from the Rich header (`pe_rich.rs`), and not yet checked on these modules.

`Also:` sources image artifacts (served, K3/K4/K6), dump heaps, stacks and globals (served, K1/K2), private executable memory (served, K8), symbol-server PDBs (served for system modules, K9), sigdb (VectRE's, consumed), emulation (served, P0b/P4 Observed); consumers VectRE (served through the facade), function map and call graph (served), emulator (served by K6 prototypes), next-patch analysis (served, K7), other debuggers (deferred, K10); states as listed above, all distinct; .NET heap (refused for now, named) | Frame change: "move truth to the artifact or the running process": kept, as the ordering principle; inference fills only what neither states.

**Reordered 2026-10-10 (owner).** At VectRE's request after its RX-INV audit, the order after K3 becomes: K3 → **FACADE4** (R19′ `frame_facts` with chains folded, R20, the R8-repeat cancellable doors; R24 was already delivered in FACTS 15) → **R9 T3a → T3c → T4 → T5a/T5b** (API prototypes and the import-stack purge from winmd) → K2-UNWIND → K5 → K4 → K6 → K7. The reason: VectRE's stage CS (readable C) is limited mostly by missing callee signatures and missing frame truth. FACADE4 also prepares K2-UNWIND, which reads the same UNWIND_INFO. VectRE's new requests R31–R35 and the R16 resend are queued in `docs/VECTRE-REQUESTS-STATUS.md` (rows 61–66); their place in the order is set later.

**ARCH-AUDIT inserted 2026-10-10 (owner).** The order after K3 is now ARCH-AUDIT → FACADE4 → R9 T3–T5 → K2-UNWIND → K5 → K4 → K6 → K7. ARCH-AUDIT turns layer and consistency rules into machine checks before the new doors of FACADE4 and R9 are built:
1. Declared layers for rdex's modules (engine, byte readers, facts, execution, facade), with an xtask guard that turns the gate red when a lower layer imports a higher one. It closes the known inversion: `pe_imports.rs` uses `executor` and `winapi`.
2. One module-view concept for dumps: captured pages first, then the disk file only for pages the dump lacks, behind an identity check. Census, data map and function map all read through it.
3. The remaining file/memory reader pairs (27 `*_from_memory` functions) move onto `ByteSource`, so each reader has one body.
4. The independent work meter and the linear-bound fuzz oracle extend from `data_map` to every byte reader.

The reframing skill is run on the layer split before implementation.
