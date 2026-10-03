# K2 method: live objects in a dump, without fabrication

Status: **method, 2026-10-02.** It was derived with the `reframing-hard-problems` skill at the Full tier, with an adversarial pass. The ranking is **provisional** until the witness measurement below runs. It builds on K1 (heaps), P2 (RTTI-less vtables), P4 (`rdex::evidence`) and DUMP-CORPUS (truth).

**Scope (owner, 2026-10-03).** K2 is a generic C++ object census. It is validated on the DUMP-CORPUS witnesses, where the truth is exact, and on ordinary process samples (Notepad++, 7-Zip, Notepad, Calculator). Application-specific object tables, and dumps outside that sample set, are out of scope. The "registry" proof below is an abstract extension point only.

## Verdict
The winner is an **evidence-graph classifier**. Every captured word that equals a known vtable head becomes a *candidate*. A candidate becomes an object only when independent proofs agree, and each object carries a state, a tier and its proof.

- **Why it wins.** It is the only candidate that passes both gates on the reference below: no fabricated live object, and recall across heap, stack, globals and custom pools.
  - The naive scan fails precision. The P0 census read three back-to-back vtables as one run, and a stale vptr counted as live.
  - Heap-start-only fails recall on stacks, globals, arrays and a custom pool allocator.
- **What would overturn it.** On the witness corpus, the cheap rule "vptr at a busy block's start" reaches the same recall and precision as the full classifier. In that case the extra proofs are cost without benefit, and the cheap rule becomes the whole method.

## Reference fixed before ranking
- **Truth.**
  - The DUMP-CORPUS witness `truth.json`: live objects with address, class and vfptr offset, freed objects, globals, stack objects.
  - On ordinary samples, the witness `truth.json` is the oracle. A program's own object table is an abstract extension point, used only when its layout is proven on that sample. No named product is part of this method.
- **Inputs.**
  - Samples: the witness legs (x64, WOW64 32- and 64-bit writer, segment heap, CRT debug) and ordinary process dumps.
  - Edge: MiniDumpNormal and PrivateReadWrite dumps (memory lost), objects mid-construction, arrays from `new[]`.
  - Hard cases: vtable-like words in data, cyclic pointer graphs, large dumps.
- **Requirements.**
  - Precision of the Live tier is at least 99.5% on the witness, and 100% for Proven.
  - Recall is reported per location (heap, stack, global, pool), never pooled.
  - Stale objects are never reported as live.
  - Work is linear in captured bytes and cancellable.
  - Every state is distinct.

## States kept distinct (an object's `state`)
| State | Meaning | Its proof |
|---|---|---|
| `Live` | In use | A busy K1 block, or a global, a stack frame, or a registry entry; start offset legal; all of its vfptrs consistent |
| `Stale` | A freed object's remains | The K1 block is **free**. The class is "at least X": the destructor chain rewrote the vptr to a base class (DUMP-CORPUS: 5 of 6 freed witness objects), so the complete class is unknowable |
| `InConstruction` / `InDestruction` | Captured mid-lifecycle | A busy block holds a base vptr, and some thread's stack has a return address inside that class's constructor or destructor (P2 knows those functions) |
| `Embedded` | A member subobject | The vptr lies inside another object's extent, at an offset that is not one of the container's base offsets |
| `ArrayElement` | Created by `new[]` | A count cookie, then elements at sizeof stride |
| `Unverified` | A vptr-like word only | No proof beyond equality to a vtable head. **Never counted as an object** |
| `NotCaptured` | Memory the dump lacks | The truth is the dump's memory list (as in K1). "Unknown" is never "no object" |

Each state also carries the dump's world (32- or 64-bit) and its tier from `rdex::evidence` (`Proven` / `Observed` / `Candidate`).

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

## Unchecked
- Whether a custom pool in a sample is the CRT heap or the program's own allocator. The census will show it.
- The layout of a program-owned object table, if a later sample proves one: data pointer, count, capacity. Not part of this method.
- `new[]` cookie layouts per compiler.
- How often real dumps capture threads mid-constructor.
- That the witness's "base vptr after free" generalises. It holds for MSVC destructor chains, but a class without a polymorphic base keeps its own vptr: 1 of 6 on the witness.

`Also:` sources vptr words (served), the RTTI COL offset (served, exact start), P2 heads (served), K1 heap state (served), roots (registers, stacks, globals, TLS; served), a program-owned object table (refused until a sample proves its layout; COM and CRT later), lifecycle via thread stacks (served); consumers VectRE CLS (served via facade), P4 Observed tier (served), P5 field facts (served); states as tabled, all distinct; not-captured memory (refused as unknown, never "no object") | Frame change: "move truth to a table the program itself keeps": kept as an abstract proof, not as a named product.
