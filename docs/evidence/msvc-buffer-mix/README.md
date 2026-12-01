# Compiler-produced arithmetic: Windows, rdex, Unicorn and a mathematical reference

**Engine tested:** `014310f19d182befa79cbd1410eff6c90721951b`. MSVC
19.52.37029 compiled the same bounded C function for x86 and x64, at `/Od`
and `/O2`. Each DLL ran in a native Windows caller of matching bitness and
through a downstream Rust client using the public rdex call APIs. A pinned
Windows x64 Unicorn 2.1.4 binding executed its compiled text with the matching
guest ABI. The four text sections have distinct hashes.

Each variant has five keys, four lengths and two consecutive calls: **40
observations per variant, 160 total per engine**. The second call uses the first
call's buffer and return value. Checks include the low 32-bit return and all 18
words: 16 array elements and both guards, including elements the function must
not change. The two emulators place the buffer across a guest page boundary.
A Python model rotates by slicing a doubled integer, rather than copying the
C shift expression. All three execution streams matched the model. The live
comparator rejected a changed return, either guard and an interior word.

This evidence is for **one** function, not 160 different algorithms or four
Rust host configurations. It does not compare the full machine state, an OS
loader, fault handling, timings or VectRE. The Windows DLLs and native runners
were hashed around their native calls; the DLL identity was checked again
around the rdex run and on reading the text for Unicorn.

## Recheck

* `python -IB verify.py` checks the saved source identities and all 12 streams
  against the independent arithmetic without loading any PE or Python package.
  The offline verifier identifies this specific published observation: relabeling
  the engine, peer, timing or release status does not make it a new result.
  Receipt whitespace, ZIP member order and compression do not affect identity.
  Run `python -IB test_snapshot.py` for the data-only regression checks. This
  is drift detection against the checked-in evidence, not a signature.
* For a fresh measurement on Windows, use a clean tracked checkout, installed
  stable Rust with cached dependencies, MSVC x86/x64, and a trusted local
  Unicorn 2.1.4 wheel installation. Run one build at a time. From this folder:

  ```text
  python -IB collect.py <repo> <new-output-directory> <path-to-vcvarsall.bat>
  python -IB compare.py <repo> <trusted-wheel-site-directory> <output-directory>
  ```

  The collector compiles both callers and does not reuse an old native CSV.
  The comparator rejects a substituted native core. The first collection
  attempt used a mismatched Cargo feature declaration and was refused by
  `--locked`; no results from that attempt were credited. The successful run
  used the existing downstream lock with its declared optional feature aliases.
  `observations.zip` contains observations and compiler logs, not executables.
