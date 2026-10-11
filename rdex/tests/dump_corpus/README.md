# The dump corpus (task DUMP-CORPUS)

A matrix of dumps of the same frozen process, each with a truth beside it.
It shows what each dump writer loses and where rdex's heap walk differs,
before K2 (objects) reads it.

The dumps live outside the repository, in `D:\rdex-corpus\` (about 12 GB
on 2026-10-03), with their manifest: each dump's path, SHA-256, size,
writer, flags, process, architecture and view, moment, and truth file. The
manifest is never committed, because its hashes change on every run.

What is committed is the matrix spec, `matrix.tsv`: every cell
`dump-corpus` takes (process, writer, flags, moment, arch), witness and
real, and nothing a run changes. `corpus-check` names the cells the local
manifest lacks.

## Commands

```bash
cargo xtask dump-corpus                      # the seven witnesses, every writer
cargo xtask dump-corpus --only x86           # one witness (see WITNESSES in run.rs)
cargo xtask dump-corpus --manual-slot        # and wait for the owner's dump
cargo xtask dump-corpus --real <pid> --label <name>
cargo xtask dump-corpus --real-start <exe> [--arg <a>]... [--image <name>] --label <name>
cargo xtask dump-corpus --write-spec         # regenerate matrix.tsv from the code
cargo xtask corpus-check                     # counts only
cargo xtask corpus-check --inject all        # prove each comparator reports a known difference
cargo xtask corpus-check --refresh-facts     # re-read every dump with rdex first
cargo xtask corpus-check --refresh-cdb       # re-run cdb instead of reading its cached text
```

Neither command is a gate step. They need:
- MSVC, found through `vswhere`, or set `VCVARSALL`;
- cdb, at `C:\Program Files (x86)\Windows Kits\10\Debuggers\{x64,x86}`,
  or set `RDEX_CDB_DIR`. The symbol path is
  `D:\remu64-symbols;C:\Symbols;srv*<corpus>\sym*https://msdl.microsoft.com/download/symbols`,
  or set `RDEX_CDB_SYMBOL_PATH`;
- gigabytes of disk.

The gate does not run either command. It runs these instead:
- The tests of `xtask/src/corpus/`:
  - the cdb parser, on captured witness text;
  - the truth, manifest and spec schemas;
  - every comparator, each against an injected difference.
- `rdex/tests/heap_host_oracle.rs`, which builds and parks the object
  witness.

### The globals witness (task K3g)

`cargo xtask dump-corpus --globals` (or `--only globals-<config>`) dumps
the global-objects witness of task K3a, `rdex/tests/class_witness/src/
globals.cpp`, for the data map's dump door:

- the sixteen executables `cargo xtask class-witness` builds, taken from
  `target/class-witness/<config>/` only when their SHA-256 is the one the
  class witness's `manifest.tsv` records, so its committed
  `truth/<config>.tsv` is their truth (copied beside the dumps);
- two DLL legs, the same source with `/LD` (x64 and x86, `/GR /O2 /MD`),
  loaded by `globals_host.c`; their truth is extracted from their own PDB
  (`examples/class_eval.rs --extract`).

`dump_at.c` starts each one under the debugging API and writes the dump
when it reaches `main` (the DLL host's `host_loaded`): every dynamic
initializer has run and no `atexit` function has. Each leg is dumped with
`MiniDumpWithFullMemory` and with `MiniDumpNormal`, 36 cells of the spec.

`corpus-check` reads each with `examples/globals_dump_eval.rs` (the
object census, then `data_map_of_dump_module` with it) and fails on:
- a class claim of the map that is wrong, at any tier, on any dump;
- an item the census contests, or a `PE0252`: at `main` no global is
  destroyed;
- on a full-memory dump, a class claim that is not `Observed`, or a `/GR`
  leg with no class claim;
- an executable built `/MD` without its `PE0255` (its table lives in the
  CRT DLL; a `/MT` one calls no CRT import, and no table is located);
- a DLL leg's full dump whose onexit table does not decode to exactly the
  truth's registrations, or with a `PE0254`.

Under `--inject`, one right `Observed` claim is turned wrong in the
parsed counts (`flip-global-class`), and the rule must report it.

### The data map over the whole corpus (task K3h-d)

`examples/datamap_corpus.rs` runs the data map's dump door over every
module of every dump the manifest lists and prints counts only: items per
kind and tier, partial maps, each ceiling reached, refused sources, panics,
and empty maps of a readable image. It is not part of `corpus-check` and
has no truth; its dated record is `rdex/tests/datamap_corpus.recorded`.

### `corpus-check`'s exit

`corpus-check` fails in these cases:
- **Nothing was compared.** No comparator compared a single unit.
- **A bound was exceeded.** A parked witness's full-memory writers
  disagree on more than 16 zero pages or 256 stack words.
- **The census breaks the method** on a witness dump (task K2; strict
  since stage RED, `violations` in `xtask/src/corpus/census.rs`):
  - a wrong state or a wrong class, at any tier. A stale object must be
    `at_least` the class its stale vptr names. Any `live` inside a freed
    record that no live object starts at is wrong, whatever the block;
  - the live state's precision below 99.5%;
  - a freed object reported live;
  - a decoy reported as an object;
  - a lifecycle set apart as unknown (`live` with
    `object.lifecycle.unknown` for an object the truth has in construction
    or destruction) with no census refusal naming **the thread the truth
    parked with that object** (`PE0191` or `PE0197`, subject `thread <id>
    …`; task K2 fix round G3 — any `PE0191`/`PE0194`/`PE0195` anywhere used
    to excuse every one), at any tier (`LIFECYCLE UNEXCUSED`);
  - on a full-memory dump, any location whose compared truth objects are
    not all found (`RECALL_TOLERANCE` = 0, set from the measured GREEN
    figures, 58/58 per leg; fix round G3);
  - none of the compared objects found, unless a census refusal
    (`PE0190`..`PE0194`) explains it; `PE0195` (an executable section the
    census could not read whole), `PE0196` (the vptr words its two
    copy-versus-instance rules withheld) and `PE0197` (the lifecycles it
    left undecided) are counted and excuse nothing;
  - a `PE0190` naming the witness's executable in a full-memory dump.

  Every report whose vftable lies in the witness's module is judged, its
  class named by the truth or not (fix round G3), except the toolchain's
  classes the truth names in `foreign` — `type_info`, whose instances are
  the RTTI type descriptors in `.data` — which are counted by name and set
  apart. Since fix round G3 an `in_construction` or `in_destruction` report
  is always at the candidate tier (ruling L1), so a wrong lifecycle is
  counted and listed, not a failure.

  Each wrong report and each missed object is listed with its witness
  address (`WRONG`, `MISSED`).
- **Under `--inject`**, any of:
  - an injection was skipped (each one is named);
  - an injection was not reported (each one is named);
  - a comparator compared units but reported no injection.

The report ends with one totals line per comparator: the units it compared,
its skips by reason, and its injections reported, not reported and skipped.

### What `dump-corpus` does

1. **Builds the witness.** This is `tests/heap_witness/heap_witness.c`
   with `objects.cpp` and `/DRDEX_WITNESS_OBJECTS`, using `/Zi` and a full
   PDB. It is built for:
   - x64 and x86 (a WOW64 process) at `/O1`, `/Od` and `/O2`;
   - x64 with the segment-heap manifest.
2. **Parks the witness.** The witness builds the K1 heaps and the object
   set, locks every heap, walks it, and prints `parked <pid> <arch>`.
3. **Dumps the parked process with every writer:**
   - `MiniDumpWriteDump` full (moment `t0`);
   - full again one second later (`t1`, the stability pair);
   - normal, privrw and filter;
   - for an x86 witness, the same four from a 64-bit writer too;
   - cdb `-pv` `.dump /ma` and `/mf`, with x86 and x64 cdb for an x86
     witness;
   - the manual slot, if asked;
   - full again (`t2`).
4. **Releases the witness.** It walks its heaps again and writes
   `truth.json`.
5. **Reads every dump, twice.**
   - rdex reads each dump into `<dump>.facts.tsv`
     (`rdex/examples/corpus_facts.rs`).
   - cdb reads each dump into `<dump>.cdb-list.txt` (`!heap; lmvm ntdll`)
     and `<dump>.cdb-walk.txt`. The cdb text is cached under a key: the
     dump's SHA-256, the symbol path, cdb's version, and the ntdll PDB cdb
     loaded. `corpus-check` reads it only when the key answers for this
     dump, this symbol path, this host's cdb, and one of the dump's own
     ntdll PDBs.
   - A refresh deletes the key first and writes it last.
   - A walk without its end marker is a named skip.
   - So is a cdb run that exits abnormally.

Every child runs under a timeout. Past it, the child is killed by the
handle of the process this command started, never by image name.

### Real processes

`--real` and `--real-start` install nothing. Notepad++, 7-Zip File
Manager, Notepad and Calculator can be started by the command:

```bash
cargo xtask dump-corpus --real-start 'C:\Program Files\Notepad++\notepad++.exe' --arg -nosession --arg -multiInst --label notepadpp
cargo xtask dump-corpus --real-start 'C:\Program Files\7-Zip\7zFM.exe' --label 7zfm
cargo xtask dump-corpus --real-start 'C:\Windows\System32\notepad.exe' --image Notepad.exe --label notepad
cargo xtask dump-corpus --real-start 'C:\Windows\System32\calc.exe' --image CalculatorApp.exe --label calculator
```

**Which processes `--real-start` claims and closes:**
- It claims as its own only a new process of the image that started at
  or after the launch, by its start time.
- It never claims the launcher.
- It never claims a process whose start time cannot be read, so a
  user-started one is never touched.
- If several of its own persist, it closes all of them by PID, and the run
  fails.
- When it is done, it closes every process it claimed, by PID, on every
  path.

`--real <pid>` attaches to a process that is already running and never
closes it.

The report is counts only. No address or byte of a real process goes into
a committed file.

### The manual slot

`--manual-slot` prints the parked PID and a folder, then waits. It stops
waiting when a `.dmp` appears there and stops growing, or when Enter is
pressed. Nothing in the command runs the owner's tool.

## What each tier proves

### 1. The witness's own truth (`truth.json`, exact)

The process itself took it at the park point. It records:
- `HeapWalk` of every heap;
- each live object's address, class, storage, and every vfptr's offset
  and value;
- each freed object's former address;
- every class's vftables with each vfptr's destructor chain;
- globals, and a decoy vptr stored as data;
- the thread parked with each object it holds mid-lifecycle (fix round
  G3), and the toolchain's classes in the witness's module whose instances
  it does not list (`foreign`: `type_info`);
- modules and threads.

What `corpus-check` holds to it:
- **Heap blocks.** rdex's blocks are held to the walk: address, state
  and size. `heapwalk_after` and `threads_after` were taken on release; a
  block that moved between the two walks is left out and counted.
- **Objects.** The object set is counted:
  - vptrs captured as written;
  - objects inside busy blocks.
- **Freed objects**, word by word at each vfptr offset:
  - `own`, `base:<class>` or `root:<class>` (on its destructor chain);
  - `foreign` (another class's vftable: the memory was reused);
  - `data`;
  - `absent`.
- **The stale-vptr rule K2 leans on.** A freed object's stale vptr is any
  vftable on its class's destructor chain at that offset, the class's own
  and the root's included. A back-end free overwrites offset 0 with the
  free list's links: the freed BigShape holds data there at every
  optimisation level.

### 2. cdb `!heap` (independent, on any dump)

- **What is run.** `!heap` lists the heaps and their kinds, and
  `!heap -hl <heap>` walks each one.
- **Never `!heap -hl 0`.** On this host's cdb (10.0.28000.2526,
  ntdll 10.0.26100.7920), `!heap -hl 0` walks one heap into another:
  - heap 3's back-end entries lie in heap 1's segment;
  - heap 4's walk stops on "unable to read heap entry".

  `xtask/src/corpus/fixtures/cdb_heap_all_failure.txt` keeps the text,
  and a test reads the symptom out of it.
- **The comparison.** Blocks are compared by header address, state and
  size. Two differences of vocabulary are counted apart, each with its
  evidence (`EXPLAINED` in `compare.rs`):
  - cdb lists a segment's header as a busy block;
  - rdex's `Marker` blocks are busy to cdb.
- **Named skips, never a pass:**
  - a segment heap (`-hl` lists the NT heap only);
  - cdb output that is unparsable, cut short or over its bound;
  - a stale cache key;
  - a dump without ntdll data, where cdb cannot list the heaps. In that
    case cdb walks rdex's addresses and the report says so.
- **Without ntdll data, cdb's LFH walk is wrong.** It starts each LFH
  subsegment's blocks at a wrong offset and prints `busy (metadata)`. On a
  witness, `HeapWalk` arbitrates every disagreement.

### 3. Writer against writer (the same moment)

- Pages only one writer has, and pages a writer lacks of the union.
- Streams.
- Module identity fields: size, timestamp, checksum, CodeView id and file.
- **Zero pages.** Every other full-memory writer judges each zero page a
  writer holds (dbghelp full, and cdb `/ma` and `/mf`), when it holds the
  page whole:
  - all non-zero and equal: a suspected fabrication;
  - any disagreement: unstable, counted;
  - held here in part, or by no full writer whole: not judged, by reason.
- **Stack words.** Each thread's stack words (32-bit) are judged the same
  way, as scrubbed to zero, changed, unstable, or not judged. This is
  where FilterMemory's effect would show.
- **The stability pair.** Heaps and blocks of `t0` against `t1`.

## Injections

`--inject all` re-runs each comparator over the live facts with one known
difference:

| Injection | Comparators it targets |
|---|---|
| a dropped block | rdex against HeapWalk, rdex against cdb, HeapWalk's arbitration, the stability pair |
| a flipped state | the same four |
| a dropped heap | heaps only cdb, heaps only rdex, heaps missing against HeapWalk |
| a zeroed page | fabricated zeros |
| a zeroed stack word | stack words |
| a dropped range | pages lacking, pages only here |
| a dropped stream | streams |
| a changed CV record | module identity |
| a changed vptr word | objects |
| a dropped module or thread | modules and threads |
| a dropped manifest row | the matrix spec |
| a dropped census object | census vs truth (an object missed) |
| a flipped census state | census vs truth (a wrong report) |
| a flipped census class | census vs truth (a wrong report) |
| a dropped census object on a full-memory dump (`drop-census-recall`) | census vs truth (a recall-floor violation: the run fails) |
