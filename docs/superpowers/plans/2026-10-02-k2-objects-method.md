# K2 method: live objects in a dump, without fabrication

Status: **method, 2026-10-02; implemented and measured green, 2026-10-05 (stage GREEN, then its part 2: the review's silent failures, the typed facade, the cancel latency and the security review's cap defeat; then fix round G3: a lifecycle is a hypothesis held at `candidate`, ruling L1, and the re-review's fail-closed closures — see Measured again, fix round G3).** It was derived with the `reframing-hard-problems` skill at the Full tier, with an adversarial pass. The ranking is **measured** (2026-10-03, see Measured below). Over the 44 full-memory witness cells, the classifier finds every truth object at every location, and every state and class it reports at the proven and observed tiers is right; its two honest limits sit at the candidate tier, counted and listed (see Measured again, 2026-10-05). The 2026-10-03 figures below were taken before the code review's counter-examples were in the witness, and the stage-RED witness refuted some of them: read them as the ranking's evidence, not as today's accuracy. Rule B finds 924 of 1804 (heap only) with 836 of 978 right, so the falsifier does not fire. Reachability adds no precision and is dropped as a tier proof. It builds on K1 (heaps), P2 (RTTI-less vtables), P4 (`rdex::evidence`) and DUMP-CORPUS (truth).

**Scope (owner, 2026-10-03).** K2 is a generic C++ object census. It is validated on the DUMP-CORPUS witnesses, where the truth is exact, and on ordinary process samples (Notepad++, 7-Zip, Notepad, Calculator). Application-specific object tables, and dumps outside that sample set, are out of scope. The "registry" proof below is an abstract extension point only.

**Scope (owner, 2026-10-03).** K2 is a generic C++ object census. It is validated on the DUMP-CORPUS witnesses, where the truth is exact, and on standard real processes (Notepad++, 7-Zip, Notepad, Calculator). Engine-specific object registries and game-client dumps are out of scope. The "registry" proof below is an abstract extension point only.

## Verdict
The winner is an **evidence-graph classifier**. Every captured word that equals a known vtable head becomes a *candidate*. A candidate becomes an object only when independent proofs agree, and each object carries a state, a tier and its proof.

- **Why it wins.** It is the only candidate that passes both gates on the reference below: no fabricated live object, and recall across heap, stack, globals and custom pools.
  - The naive scan fails precision. The P0 census read three back-to-back vtables as one run, and a stale vptr counted as live.
  - Heap-start-only fails recall on stacks, globals, arrays and a custom pool allocator.
- **What would overturn it.** On the witness corpus, the cheap rule "vptr at a busy block's start" reaches the same recall and precision as the full classifier. In that case the extra proofs are cost without benefit, and the cheap rule becomes the whole method.
- **Lifecycle is a hypothesis (fix round G3, ruling L1).** What a thread is doing to an object — `in_construction`, `in_destruction` — never rises above `candidate`; its proofs stay listed, so the hypothesis and its chain are visible. **Why:** three review rounds each found a critical wrong lifecycle verdict from an ordinary MSVC code shape (an inline constructor, a slot-0 that is not the destructor, a copy constructor's source, a `switch` case, a virtual destructor in a later slot). The analysis's domain is every shape a compiler emits, and the tier thresholds (proven 100%, observed ≥ 99.5%) cannot rest on an open domain. **Falsifier:** if a consumer needs lifecycle at `observed`, the full analysis is the route — `this`-slot tracking through every frame's stack, a may-analysis of every path, seeds in any slot — with the re-review's C1–C3 witness cases (`Whole9`, `Switch10`, `Later11`) as its acceptance.

## Reference fixed before ranking
- **Truth.**
  - The DUMP-CORPUS witness `truth.json`: live objects with address, class and vfptr offset, freed objects, globals, stack objects.
  - On ordinary samples, the witness `truth.json` is the oracle. A program's own object table is an abstract extension point, used only when its layout is proven on that sample. No named product is part of this method.
- **Inputs.**
  - Samples: the witness legs (x64, WOW64 32- and 64-bit writer, segment heap, CRT debug) and ordinary process dumps.
  - Edge: MiniDumpNormal and PrivateReadWrite dumps (memory lost), objects mid-construction, arrays from `new[]`.
  - Hard cases: vtable-like words in data, cyclic pointer graphs, large dumps.
- **Requirements.**
  - **Lifecycle (ruling L1, fix round G3).** An object the lifecycle analysis puts in construction or destruction is reported at `candidate`, never higher, with its lifecycle proof listed; `object.lifecycle.unknown` keeps its meaning, and every unknown one is named, per thread, in a `PE0197`. The comparator excuses an unknown lifecycle only where a census refusal names the thread the truth parked with the object.
  - **Recall floor (fix round G3).** On a full-memory witness cell every location's compared truth objects must all be found: tolerance 0, set from the measured GREEN figures (58/58 per leg). A census that loses one fails the run.
  - **Tier policy (ruling R8, 2026-10-03).** On every witness cell: `proven` precision 100%; `observed` precision at least 99.5%, judged on state and class. A wrong state or class at observed or proven, a freed object reported live at observed or proven, or a decoy reported at observed or proven fails the run. The `candidate` tier has no threshold: its precision and the truth objects found there are printed per cell, and each wrong candidate is counted and listed by address (`candidate wrong: N`). Each cell prints its tier distribution, so a census that pushes everything into candidate is visible. `xtask/src/corpus/census.rs` (`violations`) enforces exactly this.
  - Recall is reported per location (heap, stack, global, pool), never pooled.
  - Stale objects are never reported as live.
  - Work is linear in captured bytes and cancellable.
  - Every state is distinct.

## States kept distinct (an object's `state`)
| State | Meaning | Its proof |
|---|---|---|
| `Live` | In use | A busy K1 block, or a global, a stack frame, or a registry entry; start offset legal; all of its vfptrs consistent |
| `Stale` | A freed object's remains | The K1 block is **free**. The class is "at least X": the destructor chain rewrote the vptr to a base class (DUMP-CORPUS: 5 of 6 freed witness objects), so the complete class is unknowable |
| `Embedded` | A member subobject | The vptr lies inside another object's extent, at an offset that is not one of the container's base offsets |
| `ArrayElement` | Created by `new[]` | A count cookie, then elements at sizeof stride |
| `Unverified` | A vptr-like word only | No proof beyond equality to a vtable head. **Never counted as an object** |
| `NotCaptured` | Memory the dump lacks | The truth is the dump's memory list (as in K1). "Unknown" is never "no object" |

Each state also carries the dump's world (32- or 64-bit) and its tier from `rdex::evidence` (`Proven` / `Observed` / `Candidate`).

**The lifecycle is a second answer, not a state** (fix round G5, ruling R2). Each object that is not stale also carries a `Lifecycle`: a state — `Live`, `InConstruction`, `InDestruction` or `Unknown` — and a basis — `Complete`, or `Incomplete` with its reasons. `InConstruction` / `InDestruction` mean a thread's stack has a return address inside a function that stores one of the object's heads through its `this` (a hypothesis, candidate grade: ruling L1). **`Live` is said only on a `Complete` basis**: a completeness certificate per thread world, every condition of which was positively established (ruling R1, a whitelist; the conditions are in `rdex/src/objects/mod.rs`). Anything not established is `Unknown` with the reasons. The lifecycle does not move the identity's tier; the one coupling left is the class, `at_least` while the lifecycle is not `Live` and the object holds a vftable some known class has as a base's (or of a class whose chain is not known).

## The pipeline (one pass, then O(1) per candidate)
1. **Vtable set.** RTTI vftables give the class and **the subobject offset from the COL** (`vtable[-1]` → COL → `offset`). P2's RTTI-less heads give the constructor's `k`. `??_7` exports add more. A hash set covers every module of both worlds.
2. **One linear scan** of the captured memory, word by word, matched against the set. Its cost is bounded by memory bandwidth, and it cancels at every chunk.
3. **Object start.** For RTTI, start = word − COL.offset. This is exact and needs no guessing. For RTTI-less, start = word − k. Then `place_at` (K1) gives the heap context.
4. **Independent proofs**, each recorded as a `ProofStep`:
   - **Heap context:** busy versus free, the start at the block's user start or at a legal base offset, and the block size at least the class's minimum size (from `operator new` sizes or the registry).
   - **MI consistency:** every vfptr the class's hierarchy places (RTTI base arrays) holds a vtable of the same complete class. This proof is very strong for multiply inherited classes.
   - **Reachability:** a mark pass from roots reaches the object, interior pointers included. Roots are thread registers, captured stacks, module data sections and TLS. Edges are only pointers into proven objects. This separates referenced from orphaned objects.
   - **Registry membership:** the object appears in a table the program itself keeps, when that table's layout is proven. COM and the CRT debug heap are later examples. No product-specific table is read by this method.
   - **Lifecycle:** thread return addresses inside the class's constructor or destructor.
5. **Classify into the states above.**
   - **Proven** is a registry entry, or MI consistency plus a matching heap context.
   - **Observed** is any two independent proofs.
   - **Candidate** is a single proof.
   - **Unverified** is a bare vptr word.
6. **Object graph.** A field that points at a proven object is a typed edge, with its offset. These edges feed P5: field offsets and member types become observed facts.

## Losers
- **A, naive vptr scan.** Fails the precision gate: stale and embedded objects and data pointers all count as objects. It survives as step 2 only.
- **B, heap-start only.** Fails the recall gate on stack and global witness objects and on pool allocators. It survives as one proof inside step 4.
- **D, registry only.** Covers only objects that program already lists. It survives as the strongest proof when such a table is proven, and as an abstract oracle.
- **Emulating virtual calls on candidates.** None of it adds information beyond what the COL already gives in a static dump.
- **Known art.**
  - Volatility-style constraint scanners are A plus field constraints, with no heap state and no COL offset.
  - SOS `!dumpheap` is the managed analogue, reading the GC heap's own metadata. That is exactly the "registry" idea, and the reason D is kept.

## Adversarial pass
The strongest case for B: on ordinary NT-heap programs it is nearly as precise and far simpler. It loses recall on a custom pool: one busy block holds many objects. B also misses globals and stack objects, which the witness has. So B is kept as the fast path for Proven, but it cannot be the method.

## Measurement plan (what "stronger results" means)
1. **Extend the witness first, red before green.** Add arrays from `new[]`, a custom pool (one block, objects at a fixed stride), embedded polymorphic members, multiple and virtual inheritance, a thread parked inside a constructor and one inside a destructor, and orphaned (leaked) objects. A register root is reported only when a captured context already holds it. The witness does not write code into executable memory to create that case.
2. **Report per state and per location**, from `corpus-check`: precision, recall and stale accuracy, plus the class exactness rate (exact versus at-least-X).
3. **Ordinary samples.** Counts only, on the witness cells and on ordinary process dumps. No product-specific object table is compared.
4. **Writer sensitivity.** Rerun the corpus matrix to show how each writer's losses (PrivateReadWrite, the 32-bit WOW64 writer) move the numbers.
5. **Cost.** One scan of the largest witness cell and of one ordinary process sample, at release speed, with cancel latency.

## Falsifier
Run the measurement above. If B matches the classifier's precision and recall on every witness location, the classifier is over-built and B wins. If reachability adds no precision over heap context plus MI consistency, drop it.

## Measured again (2026-10-06, fix round G5b)

**1. `TypesClosed`.** The leaf-class rule rested on a closed world. A class derived from a leaf could live in a module the census did not read, and an object in the leaf's constructor (part of such a derived object) would read exact at proven. The rule now applies only when the type recovery is positively complete. Each of these opens it, with a reason:

- a module cut by a ceiling (`modules_cut`);
- a module refused (`types_refused`) or read in part (`types_partial`);
- a boundary module whose IAT holds a known head, or whose IAT is not read (`imports_head`);
- any unread code (`code_unread`).

Otherwise every class whose lifecycle is open is `at_least`. The `ctypes` facts line says which. RED: the ceiling-cut fixture reads `exact` without the gate. GREEN: every full witness cell and every real `00` dump is `closed`, so the witness tiers are unchanged. The normal, privrw and filter writers are open (`types_partial+imports_head+code_unread`).

**2. `StackBase` from independent sources.** The dangerous forge is downward: a TEB `StackBase` lowered (still above SP) truncated the scan and hid a parked constructor, giving `live:complete`. Now:

- The TEB's base is certified only when an independent source agrees exactly:
  - the end of the stack's reservation in the memory-info list (the contiguous rows sharing the allocation base of the row that holds SP; not trusted where a row names itself as its allocation);
  - or the end of the thread list's stack descriptor (presented world only).
- The scan reads to the highest base any source gives.
- Each disagreement is its own reason (`stack_base_disagrees_reservation`, `stack_base_disagrees_descriptor`), with the values in a `PE0197`. No source at all is `stack_base_unproven`.
- The G5 check ("limit..base in one reservation, or captured whole") is gone: it passed the downward forge.

RED:

- The unit fixture says `live:complete` with the TEB's base alone; read to the descriptor's end, the hidden frame decides `in_construction`.
- The new `lower-stack-base` injection (TEB base of the thread parked constructing `Built` set to SP+0x10) with G5's extractor (`4c1f1171`): 7/7 legs NOT REPORTED, `Built` read `live:complete`.

GREEN: 7/7 reported. The judged `live:complete` count goes to 0 with `stack_base_disagrees_descriptor`, and no refuted `live`.

| Source over the corpus's thread worlds | witness | real |
|---|---|---|
| reservation (memory-info) | 145 | 117 |
| descriptor (thread list) | 408 | 476 |
| unproven | 86 | 0 |
| disagrees | 0 | 0 |

No writer was seen rounding: every agreeing source agreed exactly, so no page tolerance was added.

The 86 unproven worlds are all the 32-bit world of a WOW64 dump written by a 64-bit writer without a memory-info list (`10-dbghelp64-full-mid`, `21-cdbx64-mf-mid` on the three x86 legs). There the descriptor is the 64-bit stack's, so nothing independent names the 32-bit `StackBase`. Those 6 cells now certify nothing, and the floor says so instead of failing. Their objects' lifecycles are `unknown`, so the x86 legs' proven counts fall to 120, 120 and 108 (base classes there are `at_least`).

No real thread drops out.

**S9 (2026-10-08, `63ddd957`).** The descriptor equals the TEB's `StackBase` on 784 of 784 witness threads, so it is a copy, not a witness. A descriptor that repeats the TEB no longer certifies, with or without a memory-info list: with no agreeing reservation that world is `stack_base_single_source` (incomplete). A descriptor that differs still counts as `stack_base_disagrees_descriptor`.

**The 64-bit world of a WOW64 thread disagrees with its reservation (res_ne=43; measured 2026-10-08 by `the_witness_corpus_measures_the_wow64_stack_gap`, ignored).** For every 64-bit world of a WOW64 thread in the witness corpus that has a reservation (43 threads, the same in presented-32 and presented-64 dumps):

| reservation end − `StackBase` | `TlsSlots[1]` − `StackBase` | reservation end − `TlsSlots[1]` | CPU area valid (`wow64_context`) |
|---|---|---|---|
| `0xb40` | `0` | `0xb40` | yes, every thread |

Every 32-bit world and every native thread reads `0` where it has a reservation. The `0xb40` above `StackBase` is the WOW64 CPU area, read from the dump bytes:

- `+0x000`: 4-byte header (`Flags` 3, `Machine` 0x14c), then the 0x2cc-byte CONTEXT32. This is the 0x2d0 bytes rdex validates.
- `+0x2d0`: a CONTEXT_EX (All: offset −0x2cc, length 0xafc), so the area ends at `+0xb00`.
- `+0x300`: a 0x800-byte XSAVE area (compaction mask `0x80000000000000fc`).
- `+0xb00..+0xb40`: 0x40 bytes not explained.

No rule changes: these worlds stay `disagrees`, and they affect no certificate today because the census reads the 32-bit world of a WOW64 process. A precise rule needs CONTEXT_EX parsing and an explained 0x40; revisit when the 64-bit world of a WOW64 process becomes census input.

**3. Cancel latency, located.** `cancel_latency` under `RDEX_LATENCY_WHERE=1` names the rdex frames, with source lines, at both ends of the largest gap and at each cancel's first `true`. `RDEX_LATENCY_WHERE_MIN=<ms>` lists every gap of at least that length. Results:

- **G4, G5 and the start of G5b:** the largest stretch ran from the function map fingerprint's last ask to `module_types`' next one, 33–41 ms, at the same ask number in all three.
- **Splitting it** found the end of the function map build, where its index maps (`Heavy`) and evidence lists were freed on the building thread, about 23 ms.
- **Fixes:**
  - `Heavy` and the builder's evidence lists now go to the reaper on success too, as they already did on a cancel;
  - `function_spans` asks every 1024 functions;
  - a cancelled module's `TypeInfo` and the analysed modules' types are buried.
- **Final run:** largest gap 26.17 ms (from `delay_load_stubs`); worst of 8 cancels 36.44 ms, all CPU, its first `true` in `rttiless::find`; the rest 0.1–12.6 ms.
- **What remains:** the largest stretch left is the end of `rttiless::find` (`bind_by_writers` and its frees), 20–44 ms depending on load.

**4. The dllimport witness** (`rdex/tests/heap_witness/imp16`, standalone, not in the matrix):

- `imp16.dll` exports `Imp16` with a `__forceinline` constructor.
- `parker.dll` has no vftable of its own. MSVC emits `mov r8,[__imp_??_7Imp16@@6B@]; mov [rax],r8`, then calls `imp16_park`, which parks the thread there.

| Extractor | the parked `Imp16`, x64 and x86 `/O2` |
|---|---|
| G4 | `live` |
| G5 | `unknown:incomplete=unread_frame`, class `exact` |
| G5b | `unknown:incomplete=unread_frame`, class `at_least`, types `open imports_head+code_unread` |

The hypothesis holds at the witness level: before G5 the parked frame passed as a boundary.

## Measured again (2026-10-05, fix round G5)

Two rulings. **R1, a whitelist:** `Live` only from a completeness certificate per thread world whose every condition was positively established. These conditions are needed for a world:

- the thread list is present and not empty;
- every thread a thread-info list names is in it, and no ID appears twice;
- each TEB is proven;
- each thread's context is read at the world's width;
- `StackLimit`/`StackBase` are plausible: one reservation of the memory-info list, or, when the dump has none, every byte between them captured;
- the stack pointer lies within them, and every word from it to `StackBase` was read;
- the instruction pointer lies in code the census read.

Each object also needs no uncertain boundary below a holder, no running function storing one of its class's heads, and no deciding parked frame. **R2:** identity and lifecycle are two answers (`ReportedObject::lifecycle`), and an open lifecycle no longer lowers the identity tier. The only coupling is the class: `at_least` while the lifecycle is not `Live` and the object holds a vftable a known class has as a base's.

Also in this round:

- one data flow per entry, with every query, gathered by a first pass; the window is charged a step per 64 bytes;
- the frame-answer key carries the direct-call targets near the return address;
- `loop`/`loopcc`/`jrcxz` back edges make loop heads;
- a module with no vftable whose IAT holds a known head (a dllimport class) counts as unread code (`MAX_IMPORT_SLOTS` = 2^20).

**The dllimport hypothesis held at the unit level.** A frame parked in such a module's inlined constructor passed as a boundary, and the object read `live` (`a_frame_in_a_module_importing_a_head_does_not_leave_the_object_live` asserts it before the fix). No witness DLL was built.

**RED:**

- the six verifier probes (a running constructor with `this` in a volatile register, a thread without context, no threads, a gap in a bounded stack, IP in unread code, a duplicated thread ID) failed 6/6 on `d2873e46`;
- the new comparator's two injections, with `d2873e46`'s extractor (`RDEX_CORPUS_FACTS_EXE`): 14/14 NOT REPORTED. Stripping the thread list *raised* its `live` count (311 → 319 on x64): with no thread, nothing could be seen constructing;
- the new comparator over the old facts found no refuted `live` on the corpus (2303/2303).

**GREEN:** `corpus-check --refresh-facts --inject all`: 0 violations, 106 dumps, 4142 census units, injections 49/49 reported for the census (the two new ones 14/14: `live:complete` → 0, reasons `no_threads` or `no_context`). Over the 44 full cells:

| Leg | cells | recall | proven | observed | candidate |
|---|---|---|---|---|---|
| x64 | 5 | 345/345 | 85/85 | 5/5 | 280/310 |
| x64-o2 | 5 | 345/345 | 85/85 | 0/0 | 285/315 |
| x64-od | 5 | 345/345 | 85/85 | 5/5 | 280/315 |
| x64-segment | 5 | 345/345 | 85/85 | 0/0 | 270/295 |
| x86 | 8 | 552/552 | 136/136 | 0/0 | 424/464 |
| x86-o2 | 8 | 552/552 | 136/136 | 0/0 | 440/480 |
| x86-od | 8 | 552/552 | 120/120 | 0/0 | 440/480 |

| Leg | Live+Complete at truth objects | in_construction | in_destruction | unknown at truth objects (reasons, over all objects) |
|---|---|---|---|---|
| x64 | 270/270 | 30/35 | 20/20 | 20 (state_unknown 10, not_proven 5, own_frame 5) |
| x64-o2 | 270/270 | 20/25 | 10/10 | 40 (state_unknown 20, open_flow 10, not_proven 5, own_frame 5) |
| x64-od | 285/285 | 25/35 | 20/20 | 5 (open_flow 5) |
| x64-segment | 270/270 | 30/35 | 20/20 | 20 (state_unknown 10, not_proven 5, own_frame 5) |
| x86 | 392/392 | 40/56 | 32/32 | 72 (unread_frame 40, own_frame 16, unnamed 16, not_proven 8) |
| x86-o2 | 408/408 | 32/48 | 16/16 | 80 (state_unknown 24, own_frame 16, unnamed 16, unread_frame 16, not_proven 8) |
| x86-od | 408/408 | 40/48 | 24/24 | 72 (unread_frame 72, disagree 8) |

- Every phase is on a complete basis (all 44 cells certified).
- `live` on an incomplete basis: 0.
- Totals: in_construction 217/282, in_destruction 142/142, `Live`+Complete 2303/2303.
- The four real processes' `00` full dumps certify: every lifecycle there is `live:complete` but 2 `state_unknown`.

**Not checked:** in a full-memory dump with no memory-info list, a forged `StackBase` raised into a captured neighbouring allocation reads as plausible.

## Measured again (2026-10-05, fix round G4)

An independent review of G3 and a security review found one critical item (C-1: the uncertain-boundary tests scanned a stack's list per object, `objects × uncertain` with nothing charged, about `2^39` on a hostile dump), five important ones (I-1 call sets cloned at every call; I-2 a lifecycle reported `live` while a thread, a world or the running function was not looked at; I-3 a COM-style `{ ULONG cRef; CFoo a; CFoo b; }` read as a proven array; I-4 the `type_info` exclusion over-broad; I-5 the lifecycle excuse per thread, not per object) and seven minor ones. Two witness cases came first: `Steal14`/`Stolen14` (a virtual `f(int flags)` testing its low bit and calling `g()`, in slot 0 before the virtual destructor; x64 `/O1` `test dl,1; je; call`, x86 `test byte ptr [esp+4],1`, `/Od` the spill and `and eax,1`) and `Com15` (two `CFoo15` of two vfptrs after `ULONG cRef = 2`, never `new[]`'d).

**RED** — G3's code (`850017a9`, built from an exported copy of the tree) on the new corpus: 88 violations, every one `CFoo15` reported `array_element` at **proven** (two per full cell); `Stolen14` read `in_construction` (at candidate) on every leg, the earlier `f` having taken the seed's place.

**GREEN** — `corpus-check --refresh-facts`: **0 violations**, 106 dumps, 4142 census units compared; `--inject all`: 35 census injections reported of 35 (the new `type-info-decoy` 7 of 7: a `type_info` report planted on the heap is judged, and wrong), every comparator 0 not reported, 0 skipped. One full cell per leg:

| Leg | proven | observed | candidate | candidate wrong | lifecycle unknown (truth mid-lifecycle) |
|---|---|---|---|---|---|
| x64 | 16/16 | 1/1 | 56/63 | 7 | 0 |
| x64-o2 | 16/16 | 0/0 (1 excused) | 53/60 | 7 | 4 (`Logger`, `Switch10`, `Later11`, `Stolen14`) |
| x64-od | 16/16 | 1/1 (1 excused) | 54/63 | 9 | 1 (`Switch10`) |
| x64-segment | 16/16 | 0/0 | 54/60 | 6 | 0 |
| x86 | 15/15 | 1/1 (1 excused) | 51/58 | 7 | 1 (`Switch10`) |
| x86-o2 | 16/16 | 0/0 (1 excused) | 50/57 | 7 | 4 (`Logger`, `Switch10`, `Later11`, `Stolen14`) |
| x86-od | 13/13 | 1/1 (1 excused) | 53/59 | 6 | 2 (`Switch10`, `Later11`) |

- **Recall 69/69 on every full cell**: heap 33, embedded 12, array 8, stack 7, pool 5, global 4.
- **Lifecycle at candidate, 44 full cells:** in_construction 217/282 (77.0%), in_destruction 142/142; `Built`'s pair 44/44 and 44/44. The wrong in_construction reports are still only C1's residue (`Whole9`'s source, its `Part9` on three legs). The `/O2` legs' new unknowns are register holders (M-1: a register never decides now).
- **New candidate wrong:** `CFoo15` ×2 per cell as `array_element` (I-3 holds it at candidate; the truth is embedded).
- **`type_info`**: 47 descriptors set apart per cell, exactly the COL-named ones the census lists.
- x86-od's proven count is 13: its vector deleting destructors are not proven, so its `Widget` array elements stay candidates (fail closed; the shape there was not traced).
- **Cost** (the host shared with another agent's work, so these are not an idle measure): `cancel_latency` run 19.5 s, 137,557 asks, largest gap 39.4 ms, worst of eight cancels 26.7 ms. The 106-dump refresh took 22 min. `census_cost` on calculator `00` full, three rounds each, same host and load: G3 median 10.3 s (min 10.2), G4 median 14.1 s (min 12.1); the deleting-destructor search spent 419,696 of its 16,777,216 steps. Where the rest of the difference goes was not profiled.

## Measured again (2026-10-05, fix round G3)

The re-review (at `074255d5`) found three critical lifecycle failures (C1 a holder not tied to the deciding frame's `this`, C2 "not proven stored" read as "provably not stored", C3 no deleting-destructor seed outside slot 0) and six important ones (I1–I6). The witness gained five cases first, each with classes of its own and its truth: `Whole9`/`Part9` (a copy constructor parked inside its member's copy), `Switch10` (a constructor parked in a `switch` case, two vfptrs), `Later11` (a virtual destructor in slot 2, parked inside it), `Counted12` (`size_t n = 1` then a polymorphic member) and `Owner13` (a copied vptr in a polymorphic owner's `char buf[]`, a decoy). The truth also records the thread parked with each mid-lifecycle object, and names `type_info` as the toolchain's class whose instances (the RTTI type descriptors) it does not list.

**Mechanisms, read from each leg's disassembly** (`dumpbin /disasm`): `Whole9`'s copy constructor stores its vptr, then calls `Part9`'s copy constructor with the source kept in a callee-saved register (`rbx` on x64 `/O1` `/O2`, `esi` on x86) or the `/Od` frame, which `Part9`'s prologue saves below; `Switch10` dispatches through a jump table on x64 `/O2` (`jmp rcx`), x64 `/Od` (`jmp rax`) and every x86 level (`jmp dword ptr [eax*4+table]`), and through a tree of compares on x64 `/O1` (even at twenty-four cases), so on the `x64` and `x64-segment` legs the call is in the flow; `Later11`'s vftable has the scalar deleting destructor in slot 2 (`test bl, 1` x64, `test byte ptr [esp+8], 1` x86), which inlines `~Later11` and calls `~Late11`.

**RED** — `074255d5`'s census on the new witness, `cargo xtask corpus-check --refresh-facts`: 332 violations. One full cell per leg (`00-*-full-t0`):

| Leg | proven | observed | wrong at proven / observed |
|---|---|---|---|
| x64 | 16/16 | 24/28 | `Counted12`'s member array_element; `Whole9` source in_construction; `Owner13`'s decoy embedded; `Later11` in_construction |
| x64-o2 | 16/17 | 23/27 | the same four, and `Switch10` live **proven** |
| x64-od | 16/17 | 22/27 | the same five, and the source's `Part9` in_construction |
| x64-segment | 16/16 | 23/27 | the first four |
| x86 | 16/17 | 21/26 | the six of x64-od |
| x86-o2 | 16/17 | 21/26 | the six of x64-od |
| x86-od | 16/17 | 22/26 | the five of x64-o2 |

**GREEN** — the fixes below, the corpus rebuilt, `corpus-check --refresh-facts`: **0 violations** over 106 dumps, 3982 census units compared; `--inject all`: 28 census injections reported of 28 (the new `drop-census-recall` 7 of 7, each failing the run through the recall floor), every comparator 0 not reported, 0 skipped. One full cell per leg:

| Leg | proven | observed | candidate | candidate wrong | lifecycle unknown (truth mid-lifecycle) | `PE0197` |
|---|---|---|---|---|---|---|
| x64 | 16/16 | 1/1 | 52/56 | 4 | 0 | 3 |
| x64-o2 | 16/16 | 0/0 (1 excused) | 53/59 | 6 | 1 (`Switch10`) | 4 |
| x64-od | 16/16 | 1/1 (1 excused) | 55/60 | 5 | 1 (`Switch10`) | 1 |
| x64-segment | 16/16 | 0/0 | 53/57 | 4 | 0 | 3 |
| x86 | 15/15 | 1/1 (1 excused) | 52/57 | 5 | 1 (`Switch10`) | 6 |
| x86-o2 | 16/16 | 0/0 (1 excused) | 52/57 | 5 | 1 (`Switch10`) | 5 |
| x86-od | 15/15 | 1/1 (1 excused) | 52/56 | 4 | 2 (`Switch10`, `Later11`) | 8 |

- **Recall 66/66 on every full cell**: heap 32, embedded 10, array 8, stack 7, pool 5, global 4.
- **Lifecycle, at candidate (ruling L1), over the 44 full cells:** in_construction 230/295 right (78.0%), in_destruction 124/124. (Corrected in fix round G4: the first count summed the ablation lines of the report too, and said 460/590 and 248/248.) The wrong in_construction reports are all C1's residue: the copy constructor's finished source `Whole9` (every leg) and its `Part9` (x64-od, x86, x86-o2). The original `Built` pair still holds: 44/44 in construction, 44/44 in destruction.
- **The candidate tier's other wrong reports** are the honest limits as before: freed `Shape`s whose reused block begins with a base vptr (1 to 3 per cell), the `Gadget` copied into a byte buffer, and now `Owner13`'s copied word (embedded, candidate — I2 took `object.heap` from it).
- `type_info`: 42 instances per cell set apart by name.
- **Cost:** `cancel_latency` (release, `--test-threads 1`): run 19.9 s (19.4 s before), 137,486 asks, largest gap 65.4 ms, worst of eight cancels 24.8 ms. The refresh of the 106 dumps took 22 min against 13 min before on this host (shared with a mutation sweep), the slot-by-slot seed search on the real modules among the suspects; not profiled.

## Measured again (2026-10-05, stage GREEN part 2)

The code review's silent-failure, API and latency findings are in, and the background security review's cap defeat with them. `cargo xtask corpus-check --refresh-facts` is **green on every cell** again: no violation anywhere, over 106 dumps, 3564 census units compared, and `--inject all` reports all 21 census injections. **Every number of the stage-GREEN table below is unchanged** — the fixes name what was silent and bound what was unbounded; they do not move an answer on a healthy dump.

| Leg | proven | observed | candidate | candidate wrong | recall | census refusals |
|---|---|---|---|---|---|---|
| x64 | 16/16 (100%) | 20/20 (100%) | 31/34 (91.2%) | 3 | 58/58 | PE0196 ×1 |
| x64-o2 | 16/16 | 20/20 | 33/36 (91.7%) | 3 | 58/58 | PE0196 ×1 |
| x64-od | 16/16 | 20/20 | 32/34 (94.1%) | 2 | 58/58 | PE0196 ×1 |
| x64-segment | 16/16 | 19/19 | 28/30 (93.3%) | 2 | 58/58 | PE0196 ×1 |
| x86 | 16/16 | 19/19 | 28/30 (93.3%) | 2 | 58/58 | PE0196 ×1 |
| x86-o2 | 16/16 | 19/19 | 26/28 (92.9%) | 2 | 58/58 | PE0196 ×1 |
| x86-od | 16/16 | 19/19 | 28/30 (93.3%) | 2 | 58/58 | PE0196 ×1 |

- **`object.lifecycle.unknown`: still 0** on every witness cell, and recall still 100% per location (heap 27/27, stack 7/7, global 4/4, pool 5/5, array 8/8, embedded 7/7).
- **The `PE0191` noise is gone.** 18 cells carried 11 empty `PE0191` each — the 64-bit world's stacks of WOW64 threads in a 32-bit writer's dump, a world that dump holds no vftable of. By the owner's ruling such a world is passed over whole: no threads, no refusal, nothing to find. 0 `PE0191` over the whole corpus.
- **The one refusal a healthy cell now carries is `PE0196`**, the decoy the witness plants: the census says which vptr words its copy-versus-instance rules withheld, instead of dropping them in silence. It excuses nothing in the comparator.
- **One `PE0190` fewer** on the 9 cells that had 19: a module listed twice at one base is analysed once now, so it is refused once.
- **A `PE0194` that nearly got through.** Saying the reach test's per-section ceiling put a `PE0194` on 59 of the 106 cells (a real `.data` over 1 MiB reaches it), and in the comparator a `PE0194` stands for “the census refused its analysis” — which would have excused the unknown-lifecycle check and the found-nothing check on every dump with a large module. The share is gone instead; `MAX_GLOBAL_WORDS` is the only bound, over every section together, and it is said when reached.

## Measured again (2026-10-05, stage GREEN part 1)

The rulings R1-R8 (the code review's counter-examples, this file's stage-RED witness) are implemented and `cargo xtask corpus-check --refresh-facts` is **green on every cell**: no violation anywhere, over 106 dumps, 3564 census units compared. `--inject all` reports all 21 census injections. The numbers below are one full cell per leg (`00-*-full-t0`); the other full cells of each leg are identical, and the Normal, Filter and PrivateReadWrite cells still find nothing (PE0190, unchanged: see Writer sensitivity).

| Leg | proven | observed | candidate | recall |
|---|---|---|---|---|
| x64 | 16/16 (100%) | 20/20 (100%) | 31/34 (91.2%) | 58/58 |
| x64-o2 | 16/16 | 20/20 | 33/36 (91.7%) | 58/58 |
| x64-od | 16/16 | 20/20 | 32/34 (94.1%) | 58/58 |
| x64-segment | 16/16 | 19/19 | 28/30 (93.3%) | 58/58 |
| x86 | 16/16 | 19/19 | 28/30 (93.3%) | 58/58 |
| x86-o2 | 16/16 | 19/19 | 26/28 (92.9%) | 58/58 |
| x86-od | 16/16 | 19/19 | 28/30 (93.3%) | 58/58 |

- **Recall is 100% per location on every full cell**: heap 27/27, stack 7/7, global 4/4, pool 5/5, array 8/8, embedded 7/7. Every state and class right at proven and observed.
- **`object.lifecycle.unknown`: 0** on every witness cell. Every construction and destruction is either decided or absent, none withheld.
- **The candidate tier's wrong reports, per cell, are the two honest limits** (ruling R4 and the reused-block limit), and they are listed by address in the report:
  - the `Gadget` copied byte for byte into a heap byte buffer at offset 16, reported `embedded`/candidate: a non-polymorphic container cannot be told from a structure with that member, because the bytes are identical. The method's answer is the tier, not a guess.
  - one or two freed objects whose reused busy block still begins with a base class's vftable, reported `live`/candidate: a busy block says the memory is in use, not that the vptr in it is current.
  - x64-o2 adds a third: a `Gadget` image left on the main stack just past the frame's own `stack_gadget`, reported `live`/candidate with no truth object there. Under R7 it is no longer "observed" — nothing points at it.
- **Measured shapes.** The deleting-destructor and `this`-store shapes MSVC emits on each leg were read from the witness builds' disassembly, not assumed; they are listed in the module doc of `rdex/src/objects/dataflow.rs`.

## Measured (2026-10-03)
Taken on `wk2` at `d9d48d4b` (facts refreshed by `cargo xtask corpus-check --refresh-facts`, 106 dumps). The ablation lines come from the comparator's new report mode (`xtask/src/corpus/census.rs`); cost from `rdex/examples/census_cost.rs`; latency from `rdex/tests/cancel_latency.rs`.

### Falsifier: rule B against the classifier
Over the 44 full-memory witness cells: dbghelp full, cdb `/ma` and `/mf`, both writers, 7 legs. That is 5 cells for each x64 leg and 8 for each x86 leg. Recall is found/compared.

| Location | Census | B |
|---|---|---|
| heap (incl. private heap) | 924/924 | 924/924 |
| stack | 176/176 | 0/176 |
| global | 176/176 | 0/176 |
| pool | 220/220 | 0/220 |
| array | 220/220 | 0/220 |
| embedded | 88/88 | 0/88 |
| **total** | **1804/1804** | **924/1804 (51.2%)** |

- **Census precision by state:** live 1408/1408, stale 380/380, array_element 220/220, embedded 88/88, in_construction 44/44, in_destruction 44/44. Total 2184/2184, 0 wrong.
- **B precision:** 836/978 (85.5%).
  - B is wrong 44 times live for a decoy, 44 for an object in construction, 44 for one in destruction, and 10 for a freed object.
  - Of the 924 heap objects B finds, 88 get the wrong state: the objects in construction and in destruction.
- **Verdict.** B misses five of the six locations and fails the live floor of 99.5%. The falsifier does not fire, so the classifier wins.
- **Limit.** B's words come from the census's own vptr scan, so B also finds nothing where the census has no vtable set (PE0190 cells).

### Reachability ablation
Reachability affects only `tier_of`, through the proof count. Proven never reads a reach proof. So removing `object.reach.*` can only move an object from observed to candidate. State, class and start do not change.

| Tier (witness classes, 44 full cells) | With reach | Without reach |
|---|---|---|
| proven | 836/836 | 836/836 |
| observed | 559/559 | 458/458 |
| candidate | 789/789 | 890/890 |

- **Witness classes.** 101 live objects move from observed to candidate (live/observed goes from 189 to 88). No verdict changes.
- **Every census object of the witness's width**, CRT classes included: 9929 move from observed to candidate, 458 stay observed, 799 stay candidate and 836 stay proven.
- **Real legs, full cells.** Moves from observed to candidate:

  | Leg | Moved | Of observed |
  |---|---|---|
  | 7zfm | 3065 | 3065 |
  | calculator | 24400 | 24610 |
  | notepad | 82905 | 103517 |
  | notepadpp | 10875 | 18330 |

- **Verdict: drop it as a tier proof.** It adds 0 precision: 100% with it and 100% without it at every tier. It changes labels only.
  - **Done (2026-10-05, stage GREEN):** `tier_of` no longer reads a reach proof. The proofs are still reported, as information.
  - Consumers then see fewer observed objects; on 7zfm, none.
- **Caveat.** The witness has no wrong object at any tier. This test cannot show reachability demoting a false object; it shows only that no such object exists here.

### Writer sensitivity
Per cell, out of the 41 live objects in the truth.

| Writer and flags | Captured | Found | Census refusals | Why lost |
|---|---|---|---|---|
| full, `/ma`, `/mf` (every writer, every world) | 41 | 41 in all 44 cells | none on x64; PE0191 ×6 in the 32-bit writer's cells of the x86 legs | nothing lost. PE0191 is the 64-bit world's stacks of WOW64 threads, which that writer does not record; it costs 0 objects |
| Normal, Filter (x64 writer; dbghelp32 on x86) | 4 (stack only) | 0 | PE0190 on all 14 modules | 37 not captured; the 4 stack objects lost to PE0190 |
| Normal, Filter (64-bit writer of WOW64) | 0 | 0 | PE0190 ×20 | all 41 not captured |
| PrivateReadWrite (every writer) | 37 (globals not captured) | 0 | PE0190 ×14 or ×20; PE0191 ×6 with dbghelp32 | all 37 lost to PE0190 |

- **Stale, per full cell.**

  | Leg | Stale | Other | Missed | Compared |
  |---|---|---|---|---|
  | x64 | 6 | 1 live on a reused busy block | 0 | 7 |
  | x64-o2 | 7 | 1 live, same cause | 0 | 8 |
  | x64-od | 7 | 0 | 0 | 7 |
  | x64-segment | 3 | 1 array_element | 3 | 7 |
  | x86 | 6 | 1 array_element | 1 | 8 |
  | x86-o2 | 6 | 0 | 1 | 7 |
  | x86-od | 7 | 1 array_element | 0 | 8 |

  - Freed objects reported live on a free block: 0 everywhere.
  - The 3 misses on x64-segment are objects whose vptr words the segment heap overwrote with data.
- **Real legs.**
  - Full cells find 613 objects (7zfm), 6022 (calculator), 24741 to 25023 (notepad: t0/t1 against mid) and 3816 (notepadpp).
  - Normal, PrivateReadWrite and Filter cells find 0 objects, with PE0190 on every module: 64, 121, 125 and 77 modules.

### Cost
Release build. The figure is the median of 5 `census_of_dump` calls, each after its own heap walk, which is timed apart. Peak is the process's working set, mapped dump pages included.

| Dump | Size (MiB) | Objects | Census (ms) | MiB/s | Peak WS (MiB) | Peak private (MiB) | PE0194 |
|---|---|---|---|---|---|---|---|
| witness x64-segment 00 full (largest witness cell) | 113.2 | 271 | 745 | 152 | 140 | 23 | 0 |
| witness x86 20 cdb-x64 `/ma` (WOW64) | 79.3 | 270 | 748 | 106 | 102 | 19 | 0 |
| 7zfm 10 `/ma` | 121.7 | 613 | 2528 | 48 | 184 | 64 | 0 |
| notepadpp 10 `/ma` | 372.6 | 3816 | 7460 | 50 | 582 | 216 | 0 |
| calculator 00 full | 426.9 | 6022 | 9770 | 44 | 676 | 262 | 0 |
| notepad 10 `/ma` | 527.8 | 25023 | 10704 | 49 | 873 | 369 | 0 |

- The heap walk takes 0.7 to 16.8 ms on the same dumps.
- The census runs at 44 to 152 MiB/s of captured memory, far below memory bandwidth. Where the time goes was not profiled. On the latency fixture the scan's two largest stretches take 0.8 s of a 19.4 s run; the other stretches named there are per-module work (RTTI and function maps from memory).

### Cancel latency
`census_of_dump` is a door in `rdex/tests/cancel_latency.rs`. Its input is the fixture's full dump of the test process, with mshtml.dll loaded and msedge.dll mapped.

- **`census_of_dump_is_unchanged_and_never_partial`: passes.** The census asks 134979 times. A cancel at ask 1, ask 67490 or ask 134979 answers `Cancelled`.
  - It runs in every build, the gate's debug one included. In debug it took 295 s on a host also running other cargo jobs, against 177 s for both tests in release. That is a new long pole for the gate suite.
- **`census_of_dump_stops_within_100_ms`: passes since 2026-10-05 (stage GREEN part 2).** It was **814.6 ms** before, 713 ms over a bound that was not weakened. Over five release runs on this host, which is also running the rest of the suite: largest gap **33.9 to 82.0 ms**, worst of the eight cancels **52.0 to 92.8 ms**, every run green. The spread is the host, not the code — the structural stretches the instrument names are all under 52 ms.
- **What the gaps were, and what fixed each** (`RDEX_CANCEL_WHERE=census_of_dump … where_the_largest_gaps_are`, three rounds):

  | Was | Where | Now | Fix |
  |---|---|---|---|
  | 691 ms, 117 ms | the vptr scan, one ask per captured region | not in the top five | an ask per `SCAN_POLL_BYTES` (256 KiB) of the range |
  | 165 ms, then 213 ms once the search alone was chunked | `delay_load_stubs`: `stretches` **joins and copies** a whole section’s present runs, then one `memmem` over the result | not in the top five | the section is joined and searched a `STUB_SEARCH_CHUNK` (1 MiB) at a time, the chunks overlapping by the pattern’s length less one, so the hits are the hits of one pass |
  | 121 ms, of which 81 ms was **freeing the function map** | the map’s last ask is inside its fingerprint; `function_spans` and the free come after | 51.9 ms (its fingerprint’s own tail) + 28.2 ms | `Checkpoint::release`, so the free is the reaper’s; an ask each side of `function_spans` |
  | 144 ms, 42 ms, then 73.6 ms in the sort alone | `module_types`’ tail, `heads_of` over every image, and **one `sort_by_key` over every module’s functions** | 28.2 ms | an ask per image, one each side of every sort, and `sorted_under` — a bottom-up merge sort asking every `SORT_CHUNK` (16,384) items, stable, tested against `sort_by_key` |
  | 85 ms | `census_under` from the drafts loop to `Lifecycle::new`: **`pointers_in` never asked the probe** over tens of megabytes of the modules’ data | under 29 ms | an ask per 4,096 positions, and one between each piece of the work around it; `tag_containers` asks every 256 blocks |
  | 49 ms, 82 ms under load | the tail of one module’s RTTI recovery, the free of its section copies among it | 43.6 ms | two polls in `scan::recover` and `Module::release`, as `bury` already did for a cancelled read (`cancel_asks.expected`: +2 asks per type recovery) |

  Nothing in `objects/` is above **29 ms** now. The two largest left are the function map’s own fingerprint tail (51.9 ms) and the two `sink.note` summaries in `scan::recover` (43.6 ms) — both outside this task’s code, both named, both under the bound.
- `thread_roots` asked the loader for a context per thread per world and each ask re-parsed the thread list; `MinidumpLoader::contexts_of_width` parses it and the system-info stream once for the whole pass (the review’s quadratic finding).

## Unchecked
- Whether a custom pool in a sample is the CRT heap or the program's own allocator. The census will show it.
- The layout of a program-owned object table, if a later sample proves one: data pointer, count, capacity. Not part of this method.
- `new[]` cookie layouts per compiler.
- How often real dumps capture threads mid-constructor.
- That the witness's "base vptr after free" generalises. It holds for MSVC destructor chains, but a class without a polymorphic base keeps its own vptr: 1 of 6 on the witness.
- A freed object whose block was reused keeps a stale vptr that reads as live or as a candidate. This is the census's honest limit: a busy block says the memory is in use, not that the vptr in it is current. On the witness it happens once per full cell on x64 and x64-o2 (live on a reused busy block), and in 3 of 7 legs as an array element.
- Type descriptors in a writable `.data` section are not served from the module's file. That is PE0190 on every module in the Normal, Filter and PrivateReadWrite cells, so those cells find 0 objects even where memory was captured: 37 of 41 objects under PrivateReadWrite, and 4 stack objects under Normal and Filter. Follow-up: RTTI-FROM-FILE.
- On x86, functions reachable only through jump tables cannot be proven by flow. Their lifecycle is unknown, never wrong.
- Frame boundaries come from every module the census analysed, those with no vftable included (fix round G3, I4); a module the ceilings cut, or code the dump does not hold, is an uncertain boundary. `MinidumpLoader::module_set()` (task MODSRC, another branch) will supply every module; until then the boundaries are the `list_modules()` records the census analysed.
- **A `this` saved on the stack is not tracked through the frames** (the re-review's C1). Since fix round G4 no register decides at all (M-1): proving a nonvolatile register is the deciding frame's would take unwinding the frames below (rdex's x64 `virtual_unwind` needs each frame's `.pdata` entry and the thread's context; x86 has none), which this round did not build. So a finished object whose pointer a callee saved below the deciding frame — the source of a copy constructor parked in its member's copy (`Whole9` on every leg, its `Part9` on four) — still reads `in_construction`, at `candidate`. The full this-slot tracking is the follow-up L1 names.
- **x64 `/O1` makes no jump table** even at twenty-four dense cases (a tree of compares), so on the `x64` and `x64-segment` legs `Switch10`'s parked call is in the flow and is decided, not unknown; the jump-table shape is measured on the other five legs.
- **Volatile registers of a WOW64 CPU area may be stale** (the re-review's M8, unverified). Since fix round G3 the census reads only the callee-saved registers, and only with a flow's proof, so a stale volatile one cannot decide; whether the callee-saved ones of that area are current is not checked.
- `type_info`'s instances (the RTTI type descriptors in the witness's `.data`) are objects of a class in the witness's module that the truth does not list. The comparator sets them apart by name (`foreign` in the truth) rather than judging them; they are true objects of the toolchain's, not the witness's.
- Whether reachability ever demotes a false object. The witness has none at any tier, so the ablation shows it adds no precision here and cannot show more.
- Where the census's time goes (44 to 152 MiB/s). Not profiled.
- Whether the 51.9 ms fingerprint tail and the 43.6 ms pair of `sink.note` summaries hold under the bound on a slower host. Measured on this one only, where five runs spread from 33.9 to 82.0 ms on the gap and to 92.8 ms on a cancel: the margin is the host's, not a figure.

`Also:` sources vptr words (served), the RTTI COL offset (served, exact start), P2 heads (served), K1 heap state (served), roots (registers, stacks, globals, TLS; served), a program-owned object table (refused until a sample proves its layout; COM and CRT later), lifecycle via thread stacks (served); consumers VectRE CLS (served via facade), P4 Observed tier (served), P5 field facts (served); states as tabled, all distinct; not-captured memory (refused as unknown, never "no object") | Frame change: "move truth to a table the program itself keeps": kept as an abstract proof, not as a named product.
