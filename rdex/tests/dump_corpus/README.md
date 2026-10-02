# The dump corpus (task DUMP-CORPUS)

A matrix of dumps of the same frozen process, each with a truth beside it.
It shows what each dump writer loses and where rdex's heap walk differs,
before K2 (objects) reads it.

The dumps live outside the repository, in `D:\rdex-corpus\` (about 9 GB
on 2026-10-02). Only `manifest.tsv` here is committed, and it lists the
witness dumps only: each dump's path relative to the corpus, its SHA-256,
size, writer, flags, process, architecture and view, moment, and truth
file. A real process's dumps are listed only in the corpus's own manifest.

## Commands

```bash
cargo xtask dump-corpus                      # the three witnesses, every writer
cargo xtask dump-corpus --only x86           # one witness: x64, x86, x64-segment
cargo xtask dump-corpus --manual-slot        # and wait for the owner's dump
cargo xtask dump-corpus --real <pid> --label <name>
cargo xtask dump-corpus --real-start <exe> [--arg <a>]... [--image <name>] --label <name>
cargo xtask corpus-check                     # counts only
cargo xtask corpus-check --inject all        # prove each comparator reports a known difference
cargo xtask corpus-check --refresh-cdb       # re-run cdb instead of reading its cached walk
```

Neither command is a gate step. They need:
- MSVC, found through `vswhere`, or set `VCVARSALL`;
- cdb, at `C:\Program Files (x86)\Windows Kits\10\Debuggers\{x64,x86}`,
  or set `RDEX_CDB_DIR`;
- gigabytes of disk.

The gate runs the tests of `xtask/src/corpus/` instead. These cover the
cdb parser on captured witness text, the truth and manifest schemas, and
every comparator, each against an injected difference.

### What `dump-corpus` does

1. **Builds the witness.** This is `tests/heap_witness/heap_witness.c`
   with `objects.cpp` and `/DRDEX_WITNESS_OBJECTS`, using `/Zi` and a full
   PDB. It is built for x64, for x86 (a WOW64 process), and for x64 with
   the segment-heap manifest.
2. **Parks the witness.** The witness builds the K1 heaps and the object
   set, locks every heap, walks it, and prints `parked <pid> <arch>`.
3. **Dumps the parked process with every writer:**
   - `MiniDumpWriteDump` full (moment `t0`);
   - full again one second later (`t1`, the stability pair);
   - normal, privrw and filter;
   - for the x86 witness, the same four from a 64-bit writer too;
   - cdb `-pv` `.dump /ma` and `/mf`, with x86 and x64 cdb for the x86
     witness;
   - the manual slot, if asked;
   - full again (`t2`).

   `t0` and `t2` are the brackets the fabricated-zero check needs.
4. **Releases the witness.** It walks its heaps again and writes
   `truth.json`.
5. **Reads every dump, twice.** rdex reads each dump into
   `<dump>.facts.tsv` (`rdex/examples/corpus_facts.rs`). cdb reads each
   dump into `<dump>.cdb-list.txt` and `<dump>.cdb-walk.txt`, cached under
   the dump's hash and the symbol path.

Every child runs under a timeout. Past it, the child is killed by the
handle of the process this command started, never by image name. A
process started by `--real-start` is closed by its PID when the command
is done, on every path.

### Real processes

`--real` and `--real-start` install nothing. Notepad++, 7-Zip File
Manager, Notepad and Calculator can be started by the command:

```bash
cargo xtask dump-corpus --real-start 'C:\Program Files\Notepad++\notepad++.exe' --arg -nosession --arg -multiInst --label notepadpp
cargo xtask dump-corpus --real-start 'C:\Program Files\7-Zip\7zFM.exe' --label 7zfm
cargo xtask dump-corpus --real-start 'C:\Windows\System32\notepad.exe' --image Notepad.exe --label notepad
cargo xtask dump-corpus --real-start 'C:\Windows\System32\calc.exe' --image CalculatorApp.exe --label calculator
```

UT2004 is a game, so the command never starts it.
1. The owner starts `E:\UnrealTournament2004\System\UT2004.exe` (x64)
   and waits at the main menu or in a match.
2. The owner finds its PID: `tasklist /FI "IMAGENAME eq UT2004.exe"`.
3. The owner runs
   `cargo xtask dump-corpus --real <pid> --label ut2004`, which attaches
   to the running process.

The report is counts only. No address or byte of a real process goes into
a committed file.

### The manual slot

`--manual-slot` prints the parked PID and a folder, then waits. It stops
waiting when a `.dmp` appears there and stops growing, or when Enter is
pressed. Nothing in the command runs the owner's tool.

## What each tier proves

1. **The witness's own truth** (`truth.json`, exact). It was taken by
   the process itself at the park point:
   - `HeapWalk` of every heap;
   - each live object's address, class, storage, and every vfptr's
     offset and value;
   - each freed object's former address;
   - every class's vftables, bases included;
   - globals, a decoy vptr stored as data;
   - modules and threads.

   `corpus-check` holds rdex's blocks to the walk: address, state and
   size. The object set is recorded and counted: vptrs captured as
   written, stale vptrs in freed blocks, objects inside busy blocks. K2 is
   what will compare it. `heapwalk_after` and `threads_after` were taken
   on release; a block that moved between the two walks is left out and
   counted.
2. **cdb `!heap`** (independent, on any dump).
   - `!heap` lists the heaps and their kinds. `!heap -hl <heap>` walks
     each one. On this host's build `!heap -hl 0` walks one heap into
     another, so it is never used.
   - Blocks are compared by header address, state and size. Two
     vocabulary differences are counted apart, each with its evidence
     (`EXPLAINED` in `compare.rs`):
     - cdb lists a segment's header as a busy block;
     - rdex's `Marker` blocks are busy to cdb.
   - These are named skips, never a pass:
     - a segment heap (`-hl` lists the NT heap only);
     - cdb output that is unparsable or over its bound;
     - a dump without ntdll data, where cdb cannot list the heaps. In that
       case cdb walks rdex's addresses and the report says so.
   - On a witness, `HeapWalk` arbitrates every disagreement.
3. **Writer against writer** (the same moment).
   - Pages only one writer has, and pages a writer lacks of the union.
   - Streams.
   - Module identity fields: size, timestamp, checksum, CodeView id and
     file.
   - Suspected fabricated zeros: a whole page written as zero that both
     full-memory brackets captured whole, equal and non-zero. A page that
     moved between the brackets is counted apart, never as fabricated.
   - The stability pair: heaps and blocks of `t0` against `t1`.

`--inject all` re-runs each comparator over the live facts with one known
difference and fails if the comparator's count does not move:
- a dropped block (rdex against HeapWalk, rdex against cdb, the stability
  pair);
- a flipped state (the same three);
- a zeroed page, a dropped stream, and a changed CV record (writer
  against writer).
