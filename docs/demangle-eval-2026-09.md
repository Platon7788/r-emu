> **Status (2026-09-28).** This is the evaluation of task DEMANGLE-EVAL, kept as
> it was written, before the switch. Its recommendation was taken: task
> DEMANGLE-UNDNAME made `rdex-undname` (`vendor/undname`), a hard fork of
> undname 2.1.2, rdex's MSVC demangler, and removed `msvc-demangler`. What the
> fork measures, and how to re-run it, is in the addendum at the end. The raw
> data of this evaluation is in `<evaluation-dir>` (corpus, harness, outputs); the
> fork's is in `<fork-work-dir>`. Neither is in the repository.

# Which MSVC demangler should `rdex::demangle` use? Measured 2026-09-28

Task DEMANGLE-EVAL (wave 6). This task measures and recommends. It changes no production code.

- **Candidates.**
  - `msvc-demangler` 0.11.0 as rdex vendors it, which is what rdex uses today. The copy is `vendor/msvc-demangler` from the wfuzz worktree at `d3235c2`, with the H1 depth counter, the FUZZ `?$` escape fix and the visit budget.
  - `undname` 2.1.2 from crates.io, a Rust port of LLVM's `llvm-undname`.
- **Reference.** dbghelp `UnDecorateSymbolNameW` from `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\dbghelp.dll`, FileVersion 10.0.28000.2526. This is the same copy rdex's `demangle_host_oracle.rs` binds.
- **Second reference.** The LLVM `ms-*.test` CHECK lines, which record llvm-undname's own expected output. The host's clang 22.1.8 install (`C:\Program Files\LLVM\bin`) ships `llvm-cxxfilt` and `llvm-pdbutil` but **no `llvm-undname`**, so no live second demangler could be run.

## Recommendation

**Move to undname, vendored and patched.** The follow-up is task DEMANGLE-UNDNAME. It should declare the rendering change as an API break.

**Decision rule** (the brief's example rule, made numeric). undname wins only if all three of these hold:

1. Its wrong-meaning mismatches against dbghelp are materially fewer: at least 10 times fewer, overall and on each population rdex's consumers read.
2. It regresses no construct that those consumers depend on, or each regression is small and fixable by a marked patch.
3. Its robustness gaps can be closed by a small, marked patch plus the limits rdex already applies (the 4,096-byte cap and its own 128 MiB stack).

**How undname does against the rule:**

1. **Wrong meaning.** Measured over 1,216,027 names that dbghelp answers:

   | | msvc-demangler | undname |
   |---|---|---|
   | wrong meaning | 121,382 | 750 (162 times fewer) |
   | refused | 122,364 | 180 (680 times fewer) |
   | wrong meaning, RTTI `.?A` descriptors | 2,223 | 4 |

   All four descriptor mismatches are a dbghelp quirk, not an undname error.

2. **Regressions.** Of undname's 750 mismatches, 385 are its own defects; the rest are dbghelp quirks or equivalent layouts:

   | defect | names | fix |
   |---|---|---|
   | `virtual` dropped from `G`/`H` thunks | 335 | two lines in `demangle_function_class` |
   | vftable `{for `A's `B'}` loses the path after `A` | 46 | a real but bounded patch; LLVM has the same limit |
   | `$1?symbol` template argument inside a template *name* garbled | 3 | — |
   | spurious `extern "C"` | 1 | — |

   Refusals: undname refuses 76 names that msvc-demangler renders. Of those, 40 are `?Q` COM interface-qualified methods such as `CDwnInfoManager::[IDwnInfoManager]::AddRef`.

3. **Robustness.** undname overflows the stack only on names of 15 KB and more when it runs on a 1 MiB stack. It never overflowed under rdex's 4,096-byte cap on a 128 MiB stack, in the probes or in 30 minutes of fuzzing.
   - The fuzz run (6.85 M inputs) found 0 panics, 0 overflows and 0 CPU-bound violations.
   - It found **25 memory-bound violations** against rdex's oracle bound, which is peak ≤ 256·n + 1 MiB. They are 2.1–9.6 MB peaks for names of 0.8–2.9 KB:
     - the bump arena grows before the parse fails;
     - back-references amplify the output: 2.6 KB became 1.04 MB, and the crate has no output cap.
   - Growth is also quadratic in template and local-scope nesting. The crate's only limit is a 2,048-node cap, which bounds everything seen at about 11 MB and 10 ms, but not linearly.
   - The patch:
     - a depth counter;
     - an output limit inside the writer, as the H1 patch gave msvc-demangler;
     - an arena or node budget scaled to the name.

**The cost of switching.**

- **Rendering changes.** About 70% of names change spelling. undname writes `, ` where msvc-demangler writes `,`, `>>` for `> >`, `*x` for `* x`, and `scalar deleting dtor` for `scalar deleting destructor`. It also prints string-literal contents where both others print `` `string' ``.
- **Dependencies.** Seven new crates enter rdex's publishable tree, including a second `thiserror` (1.x beside 2.x).
- **Licence.** `cargo deny` needs one new allow line for the `Apache-2.0 WITH LLVM-exception` licence.
- **Maintenance.** Upstream has not released since 2024-10-07.

## The corpus (built once, offline; manifest at `<evaluation-dir>/corpus/manifest.tsv`, FNV-1a-64 per source)

| source | files | names (sum of per-source distinct) | distinct |
|---|---|---|---|
| PDB `?` symbols (publics, globals, module symbols) of the 12 `SAMPLE_MODULES` images + 26 more large C++ DLLs | 38 PDBs | 1,220,414 | 1,084,133 |
| `.?AV`/`.?AU`/`.?AW4` strings in those images (what RTTI recovery reads) | 38 images | 7,524 | 6,206 |
| PDB type-stream unique names (`.?A…`, the RTTI spelling of every class/union/enum) where the PDB carries types (8 PDBs) | 8 PDBs | 181,452 | 131,373 |
| `vendor/msvc-demangler/tests/upstream_equivalence.names` | 1 | 1,094 | 1,094 |
| LLVM `ms-*.test` inputs (`llvm-cases/` and `llvm-cases/unused/`) | 21 files | 1,207 | 1,207 (798 with a CHECK line) |
| **all of the above** | | | **1,221,711** |
| hostile, robustness only: the `demangle` fuzz regressions (7) and seeds (5), FUZZ's `demangle` corpus (10,986), its 6 `demangle_v2` crash artifacts | 11,004 files | 3,318 route to the MSVC demangler | |

Notes on the corpus:

- **The 38 modules.** The 12 `SAMPLE_MODULES` are the ten System32 DLLs plus `mfc140u.dll` at both widths. The 26 added DLLs are mshtml, edgehtml, d3d12, d3d12core, dxgi, d2d1, DWrite, dcomp, twinapi.appcore, ExplorerFrame, shell32, ole32, WindowsCodecs, msxml6, jscript9, Chakra, mfcore, dwmcore, msctf, gdiplus, Windows.UI.Xaml.Controls, cdp, Windows.CloudStore, msvcp140, CoreMessaging and wininet. msedge is not installed on this host.
- **Where the PDBs came from.** 6 PDBs were read from `<local-symbol-store>`, read-only. The other 32 were fetched with `symchk` into `<evaluation-dir>/symbols`, 664 MB in all. Each PDB is matched by its image's RSDS GUID and age.
- **The H1 and FUZZ corpus** is `combase.pdb`, GUID `CED1F2D3…1`, the same file as the `pdb-combase` source here. It yields 19,600 distinct `?` names from publics, globals and module symbols. FUZZ counted 20,657. The difference is type-stream `?$…` template names: 53 of the 1,094-name extract are such names. They come in through the `upstream-equivalence` source.
- **Names dbghelp does not demangle.** There are 5,684. They are excluded from every accuracy rate, and each demangler's answers on them are counted separately. Most are 3,707 type-stream unique names that carry a `` `hash `` suffix. dbghelp and both crates refuse those, and they are not RTTI strings.

## Flags

`rdex::demangle::any` routes `?…` and `.?A…` to `demangle::msvc`. That function renders with `msvc_demangler::DemangleFlags::COMPLETE` and nothing else; name-only is never requested. So one flag set is compared: `UnDecorateSymbolNameW(…, UNDNAME_COMPLETE = 0)` ↔ `DemangleFlags::COMPLETE` ↔ `undname::Flags::empty()`.

Both crates run through the same wrapper, rdex's `msvc_render`, copied:

- the 4,096-byte cap;
- a `.?A` descriptor goes through `??_R0<descriptor>@8` with the `RTTI Type Descriptor` suffix removed;
- any other descriptor goes through `?rdex_rtti_type@@3<type>A` with the variable removed;
- the 65,536-byte output cap.

rdex's `unrenderable_pointer_modifier` refusal is msvc-demangler-specific, so undname does not get it. dbghelp gets the same `??_R0` and `?rdex_rtti_type` wrapping, as the oracle's `host_type_name` does.

## Accuracy

### How a mismatch is judged

- **Exact.** Byte-identical to dbghelp.
- **Exact mod `__ptr64`.** Identical once dbghelp's ` __ptr64` is removed. This is rdex's declared contract: `COMPLETE` minus `__ptr64`.
- **Spelling-only.** Equal under a cumulative list of rules, each counted below:
  - blanks and `__ptr64`;
  - `class`/`struct`/`union`/`enum` keywords;
  - where the calling convention sits;
  - `__int64` against `int64_t`;
  - special-name wording: `dtor` against `destructor`, `ctor` against `constructor`, `::`RTTI Type Descriptor'` against `` `RTTI Type Descriptor'``, dbghelp's `' }'` tail after `{flat}}`, and `EH` against `eh`;
  - `[0]` against `[]`, and a vtordisp offset printed signed against unsigned;
  - redundant text: `extern "C"` in a local scope, and the return type of a conversion operator;
  - string-literal contents (LLVM) against `` `string' ``.
- **Wrong meaning.** Anything else. It is then attributed to a cause by an ordered list of recognisers (`wrong_meaning_cause` in the harness). The cause names say which side is right where the grammar decides it.

### Headline (1,221,711 distinct names; dbghelp answers 1,216,027)

| | msvc-demangler (rdex wrapper) | undname 2.1.2 (same wrapper) |
|---|---|---|
| exact | 211,012 (17.35%) | 141,596 (11.64%) |
| **exact mod `__ptr64`** (rdex's contract) | **813,075 (66.86%)** | **354,344 (29.14%)** |
| spelling-only | 159,206 (13.09%) | 860,753 (70.78%) |
| **same meaning** (exact + spelling-only) | **972,281 (79.96%)** | **1,215,097 (99.92%)** |
| **wrong meaning** | **121,382 (9.98%)** | **750 (0.06%)** |
| **refuses where dbghelp answers** | **122,364 (10.06%)** | **180 (0.01%)** |
| answers where dbghelp refuses | 1,173 | 1,162 |

| population (rdex consumer) | names answered by dbghelp | msvc: same meaning / wrong / refused | undname: same meaning / wrong / refused |
|---|---|---|---|
| PDB `?` symbols (listings, the symbolizer, sigdb) | 1,082,185 | 77.85% / 119,084 / 120,605 | 99.93% / 690 / 87 |
| `.?A` descriptors (RTTI class names) | 132,620 | 97.09% / 2,223 / 1,637 | **99.997% / 4 / 0** |

Every source is in the per-source table at the end.

### Spelling levels: which rule first makes the two agree

| level (cumulative) | msvc-demangler | undname |
|---|---|---|
| blanks + `__ptr64` | 109,560 | 704,998 |
| tag keywords | 0 | 0 |
| calling-convention placement | 0 | 0 |
| `__int64` / `int64_t` | 40,069 | 0 |
| special-name wording | 9,359 | 62,475 |
| `[0]`/`[]`, signed vtordisp | 0 | 692 |
| redundant `extern "C"`, conversion-operator return type | 218 | 307 |
| string-literal contents | 0 | 92,281 |

Most of undname's spelling differences are its separators: `, ` for `,`, `>>` for `> >`, `*x` for `* x`. It also prints `dtor`/`ctor` where dbghelp has `destructor`/`constructor`. Most of msvc-demangler's are `uint64_t`/`int64_t` for `unsigned __int64`/`__int64`.

### Classified disagreements: wrong meaning, by cause

**msvc-demangler — 121,382:**

| cause | count | who is right | example (mangled → dbghelp / msvc-demangler) |
|---|---|---|---|
| adjustor/vtordisp thunk: the `` `adjustor{n}' `` / `` `vtordisp{..}' `` offset dropped, so two thunks print alike | 83,129 | dbghelp | `?GetTargetId@CDDisplayRenderTarget@@WEI@EBAAEBUtagCOMPOSITION_TARGET_ID@@XZ` → `…::GetTargetId`adjustor{72}' (void)const` / `…::GetTargetId(void) const` |
| template argument `&symbol` (address of a function or variable) printed as a type | 19,206 | dbghelp | `…DeferredTypeHandler@$1?InitializeInt8ArrayPrototype@…` → `<&private: static bool __cdecl Js::…>` / `<bool (Js::…)…>` |
| `const const`: a const pointer's cv printed twice | 9,387 | dbghelp | `?RuntimeClass_…@@3QBGB` → `unsigned short const * const X` / `unsigned short const * const const X` |
| back-reference inside a function or member-function-pointer type resolved to the wrong entry (the oracle's known `_Binder` defect, at scale) | 3,236 | dbghelp | `.?AU?$DelegateInvokeHelper@…P8?$ITypedEventHandler_impl@…` → `struct Windows::UI::Core::ICoreWindow *` / `struct ICoreWindow::UI::Core::ICoreWindow *` |
| `__unaligned`/`__restrict` pointer rendered as a reference (`& const`, `& volatile`), or `__restrict` lost outright (4) | 2,487 | dbghelp | `?GetPidl@CHTMLDlgSite@@UEAAJPEAPEFAU_ITEMIDLIST@@@Z` → `_ITEMIDLIST __unaligned * *` / `_ITEMIDLIST & const * *` |
| templated constructor/destructor printed as `ctor<…>` | 1,544 | dbghelp | `…StringReference::ctor<48>(…)` |
| 64-bit template argument truncated, or a 32-bit one printed signed | 1,596 | dbghelp | `$0CAAAAAAAAAAA@` → `35184372088832` / `0`; `$0HPPPPPPPPPPPPPPP@` → `9223372036854775807` / `-1` |
| cv on a pointer or declarator: one side has a qualifier the other lacks | 310 | mixed; see the undname table | |
| thread-safe-static guard `$TSS<n>` garbled | 98 | dbghelp | `?$TSS0@?1??Get…@4HA` → `` int `…'::`2'::$TSS0 `` / `` TSS0`…' `` |
| vftable `{for `A's `B'}` path truncated | 46 | dbghelp | |
| other: `?$I10_OUTPUT` read as a template, spurious `{for `'}` on a vbtable, and so on | 301 | dbghelp | |
| equivalent or dbghelp's quirk: conversion operator, quotes, empty pack, `?IJ@` local-scope number, `__preserve_none` | 42 | — | |

**undname — 750:**

| cause | count | who is right | example (mangled → dbghelp / undname) |
|---|---|---|---|
| **undname defect:** `virtual` dropped from a `G`/`H` (private) adjustor thunk. Its function-class table lacks `FC_Virtual` for `G` and `H`; `O`, `P`, `W` and `X` have it. | 335 | dbghelp | `??_E?$AsyncOperation@…@G7EAAPEAXI@Z` → `[thunk]:private: virtual void * …` / `[thunk]: private: void * …` |
| **undname defect:** vftable/vbtable `{for `A's `B'}` loses everything after `A`. LLVM's `SpecialTableSymbolNode` holds one target. | 46 | dbghelp | `??_7CRemoteRenderTarget@@6BIRenderTarget@@CRenderTarget@@@` → `{for `IRenderTarget's `CRenderTarget'}` / `{for `IRenderTarget'}` |
| **undname defect:** a `$1?symbol` template argument inside a template *name* (`?$Foo@$1?…`) garbled | 3 | dbghelp | `?$StronglyTypedCollectionNode@$1?Packages@NodeSpec@…` |
| **undname defect:** `extern "C"` printed twice for a local static of an `extern "C"` function | 1 | dbghelp | `?wil_details_ntdllModuleHandle@?1??wil_details_GetNtDllModuleHandle@@9@9` |
| dbghelp quirk: a const pointer (`Q`/`S` codes) printed without its `const` | 174 | **undname** (LLVM test `?h1@@3QAHA` → `int *const h1`; dbghelp prints `int * h1`) | `?g_8x1CoverageIndexToCoverage@@3QAY0LN@$$CBEA` → `unsigned char const (* X)[189]` / `unsigned char const (*const X)[189]` |
| dbghelp quirk: a variable's storage-class cv repeated as a `const` on the pointer | 96 | **undname** (LLVM test `?x@@3PEBHEB` → `int const *x`; dbghelp prints `int const * const x`) | `?_Psave@?$_Facetptr@…@2PEBVfacet@locale@2@EB` |
| equivalent, laid out differently: dynamic initializer/atexit of a local static, conversion-operator declarators, `__restrict const` order, the `??_R0` function-type declarator | 84 | — | `??__Fs_x@?1??f@@…` → `` `f'::`2'::`dynamic atexit destructor for 's_x'' `` / `` `dynamic atexit destructor for ``f'::`2'::s_x'' `` |
| dbghelp artifacts: a stray `'` after a guard, `?IJ@` misread as a name, an empty `$$V` argument | 10 | **undname** | `?_tlgEvent@?IJ@…` → dbghelp `'[::J]::`, undname `` `137' `` |
| calling-convention code `C` | 1 | open question: dbghelp 10.0.28000 prints `__preserve_none`, LLVM `__pascal` | `?f5@@YCXXZ` |

**Other constructs the brief asked about.** None is a source of undname wrong meaning. Each is either inside the same-meaning share or among the refusals.

- Lambdas, anonymous namespaces and back-references: same meaning.
- `__ptr64`: a spelling rule.
- `__restrict`: order only, 10 names.
- Member pointers: same meaning, except the storage-class quirk above.
- RTTI descriptors: 4, all the dbghelp quirk.
- `??_C@` string literals: spelling. undname prints the contents.
- vcall thunks: spelling. dbghelp adds its `' }'` tail.
- C++11 and later constructs: same meaning, including rvalue references, `auto`, `decltype`, `nullptr_t`, `noexcept` and C++20 `<=>`. dbghelp refuses `<=>`.

### Refusals

**msvc-demangler refuses 122,364 names that dbghelp answers:**

| error | count |
|---|---|
| `??_C@` string literals truncated by the compiler (`unknown escaped encoded string character @`) | 91,909 |
| `unknown func class` | 23,240 |
| `unknown primitive type` | 5,193 |
| `invalid backreference` | 918 |
| `Z expected` | 692 |
| rest | 412 |

The `unknown func class` refusals are names whose template arguments refer to a symbol (`$1?…`, `$H?…`). There are 13,106 plain functions and methods like that, plus the adjustor thunks (4,367), vftables (2,854), vcall thunks (1,302) and RTTI descriptors (1,102) that carry such arguments. Of the `.?A` descriptors, msvc-demangler refuses 1,637; 2 of those are rdex's own `__unaligned` refusal.

**undname refuses 180 names that dbghelp answers:**

| input | count | note |
|---|---|---|
| junk names from the LLVM invalid-mangling tests | 52 | dbghelp prints `??` fragments for these, which means nothing |
| `$$CF`/`$$CG`: `__unaligned` cv on a template argument | 47 | |
| `?Q` interface-qualified COM methods, `Class::[IFace]::Method` | 40 | |
| bare `?$Name@args` template names from the type stream | ~35 | not symbols |
| others | ~6 | |

**Where only one demangler answers.**

- undname answers 122,320 of the 122,364 names msvc-demangler refuses; 122,095 of those answers have the same meaning as dbghelp.
- msvc-demangler answers 136 of undname's refusals: 35 exact, 39 exact mod `__ptr64`, 2 spelling-only and 60 wrong meaning.

### The second reference: LLVM's CHECK lines (798 cases)

Compared modulo spelling and modulo the `public:`/`virtual`/`static` words the vendored CHECK lines omit.

| renderer | same text | same meaning |
|---|---|---|
| dbghelp | 231 | 704 |
| msvc-demangler | 417 | 651 |
| undname | 763 | 787 |

**Where dbghelp differs from LLVM (94 cases).** undname sides with LLVM on 84 of them and msvc-demangler on 28. These are the named cases where dbghelp is wrong or merely idiosyncratic:

- **dbghelp is wrong:**
  - it drops the `const` of a `Q`/`S` const pointer (`?h1@@3QAHA`);
  - it repeats the storage-class cv (`?x@@3PEBHEB`, `?m@@3PRfoo@@DR1@`);
- **dbghelp is idiosyncratic:**
  - it prints `__restrict` before `const`/`volatile` (order only);
  - it adds a stray `'` after local static guards.
- **dbghelp refuses** C++20 `operator<=>` (`??__M…`), multi-dimensional array variables (`?foo@@3Y123KA`) and nested `$1??$x@H@@3HA` template arguments: 11 cases.
- **dbghelp's convention:** it prints no return type for conversion operators. LLVM prints one.
- **Unclear:** `C` is `__preserve_none` in dbghelp 10.0.28000 and `__pascal` in LLVM.

### What matters for rdex's consumers

- **Names in a listing (the symbolizer and VectRE's function names).** What matters is meaning. Spelling does not.
  - msvc-demangler gives 22% of PDB symbols a wrong or no name. The biggest single loss is 83,129 adjustor thunks printed without their offset, so distinct functions share a name.
  - undname's losses are 385 names, and 335 of them still carry the adjustor offset. They only miss the word `virtual`.
- **Class names in RTTI recovery (`.?A…`).** Meaning matters, and so does the exact spelling, because VectRE shows it as the class name.
  - undname agrees on meaning for 132,616 of the 132,620 descriptors. The other 4 are the dbghelp storage-class quirk.
  - msvc-demangler is wrong on 2,223, mostly the member-function-pointer back-reference defect and `&symbol` arguments, and refuses 1,637.
  - undname's spelling differs from dbghelp's on about half the descriptors (`, `, `>>`, `*x`), and so from today's rdex output, which matches dbghelp's on 90%. The class-name strings rdex publishes change.
- **sigdb.** A signature database keys on names, so both meaning and spelling stability matter.
  - The adjustor-offset collapse is a correctness problem for any name-keyed store, and a switch fixes it.
  - Switching rewrites the spelling of about 70% of stored names, so fingerprints or keys derived from demangled text must be regenerated once.
  - Name-keyed stores that keep the *mangled* name are unaffected.
  - This is the break to declare: baseline, `breaking:` line and HANDOFF row.

## Speed

One release build. The timer is `Instant` around each call, all three on the same 128 MiB thread, with the order alternated per name. The corpus is 1,221,711 names in a fixed shuffled order. The host was loaded (FUZZ's fuzzers were running).

| renderer | median | p99 | p99.9 | mean | total |
|---|---|---|---|---|---|
| dbghelp `UnDecorateSymbolNameW` | 19.3 µs | 89.2 µs | 198.7 µs | 24.2 µs | 29.6 s |
| msvc-demangler (rdex wrapper) | **3.9 µs** | **31.8 µs** | 78.4 µs | 5.9 µs | 7.2 s |
| undname (same wrapper) | **4.6 µs** | **44.2 µs** | 110.0 µs | 7.3 µs | 9.0 s |

- undname is about 18% slower at the median and 39% slower at p99. Both are four to five times faster than dbghelp.
- The maxima, 8.3 ms and 7.4 ms, fell on 114- and 138-byte names. Those are preemption spikes, not properties of the names.
- A synthetic nesting of 200 levels of `V?$A@` (1,407 bytes) takes undname 5.3 ms. That is quadratic, and it is under the node limit; see Robustness.

## Robustness

### msvc-demangler

msvc-demangler is already fuzzed by FUZZ's `demangle` target, in the rdex oracle shape: no panic, peak memory ≤ 256·n + 1 MiB, total ≤ 1 KiB·(64·n + 4096) + 4 MiB, and CPU ≤ 700 µs·n + 150 ms.

| run | inputs | findings |
|---|---|---|
| run 1, before the fixes (about 1,283 s) | 5.5 M | 2 classes |
| run 3 (1,810 s, 4 workers) | 15.0 M | 0 |

The two run-1 classes are items 7 and 8 of `task-fuzz-report.md`: the msvc `?$XY` escape-digit panic, fixed in `714afbd`, and the `cpp_demangle` backtracking. Final coverage 5,436, features 27,324, corpus 9,426 files. Source: `task-fuzz-report.md`.

In the probes below, msvc-demangler's depth limit of 64 refuses every deep nesting family cleanly, in under 0.12 ms and 8 KB.

### undname: synthetic nesting probes

`robust scale` runs each case in a child process, so a stack overflow is observed rather than suffered.

| family | undname raw, 1 MiB stack | undname in the rdex shape (≤ 4,096 bytes, 128 MiB stack) |
|---|---|---|
| `?x@@3` + `PEA`×n + `HA` | overflow `0xC00000FD` at n = 10,000 (30 KB). n = 1,365 (4,102 B) runs: 0.52 ms, 132 KB. | never overflows. The worst case is 0.69 ms and 132 KB. |
| function-pointer nesting `P6A`…`XZ` | overflow at n = 3,000 (15 KB) | n = 300 (1.5 KB): 0.3 ms, 73 KB |
| local-scope nesting `?x@?1?`…`@4HA` | overflow at n = 3,000 (30 KB) | **quadratic memory.** n = 100 (1 KB): 264 KB peak. n = 200 (2 KB): 1.05 MB. n = 300 (3 KB): **2.10 MB**, over the oracle's 1.82 MB bound. n = 408 (4 KB): refused `MaliciousInput` at a 2.10 MB peak. |
| class-template nesting `V?$A@`…`@@` | no overflow; the node limit refuses first | **quadratic time.** n = 100: 1.1 ms. n = 200: 5.3 ms. n = 300 (2.1 KB): 10 ms and 1.05 MB, refused `MaliciousInput` |
| `?$` in a name scope | — | n = 300: 0.35 ms, 135 KB |

The mechanism has three parts:

- **The node limit.** undname's only limit is a 2,048-node cap on its interning cache, `NodeCache::intern` → `Error::MaliciousInput`.
- **What it caps.** It bounds memory and time on every probe here, at about 2 MB and about 10 ms. The fuzzer found up to 9.6 MB (see below), because the cap counts nodes, not bytes. Recursion depth is not tied to it: pointer and cv nesting recurse before they intern.
- **What prevents the overflow.** With rdex's 4,096-byte cap in front, the recursion stays far below the 128 MiB stack. It stays below even a 1 MiB stack: n = 1,363 `PEA` ran on 1 MiB.

### undname: the hostile corpus

11,004 files; 3,318 of them route to the MSVC demangler.

- Crashes: 0.
- Worst time: 116 µs.
- Worst peak: 19.9 KB, on a 217-byte name.
- undname accepts 86 of the 3,318; msvc-demangler accepts 1,235.

### undname: a 30-minute `cargo fuzz` run in the rdex oracle shape

**The target** is `<evaluation-dir>/fuzz/fuzz_targets/undname.rs`. It uses the same shape and bounds as `rdex/tests/fuzz_oracles/secondary.rs::demangle`:

- the input, lossy UTF-8, goes to the demangler only when it is `?…` or `.?A…`;
- rdex's wrapper runs first: the 4,096-byte cap, the `??_R0`/`?rdex_rtti_type` descriptor wrapping, and a 128 MiB own thread;
- a panic is a finding (rdex's `crash_hook`), and a stack overflow ends the process (`last_input`);
- peak memory ≤ 256·n + 1 MiB, total ≤ 1 KiB·(64·n + 4096) + 4 MiB, and time ≤ 700 µs·n + 150 ms. Time here is the wall time of the demangling thread; rdex's oracle measures process CPU.

`build.rs`, `sancov_sections.c`, `crash_hook.rs` and `last_input.rs` are rdex's, copied unchanged.

**The run.** `cargo +nightly fuzz run -a -s none undname`, with `-fork=2 -max_len=4200 -max_total_time=1800 -timeout=10 -report_slow_units=2 -rss_limit_mb=4096`.

- **Seeds.** 9,326 in all, which libFuzzer merged to 744:
  - FUZZ's `demangle` corpus, filtered to `?`/`.?A` names;
  - rdex's `demangle` seeds and regressions;
  - about 6,000 real names sampled from the corpus above.
- **Result.** 1,830 s, 2 workers, **6,848,084 inputs**. Final coverage 1,687, features 8,049, corpus 2,351.

| finding | count | reproduced standalone | class |
|---|---|---|---|
| panic | **0** | — | — |
| stack overflow | **0** | — | none under the 4,096-byte cap on the 128 MiB own stack. Raw overflows need 15–30 KB names on a 1 MiB stack (see the probes). |
| CPU over 700 µs·n + 150 ms | **0** | 1 `timeout-` and 21 `slow-unit-` artifacts, all 0–10 ms when re-run alone | host load in `-fork` mode, not the inputs. The worst artifact re-run takes 9.6 ms (a 2,685-byte name). |
| **peak memory over 256·n + 1 MiB** | **25** | yes, every one | **memory amplification**, in two shapes. |

The two shapes of the memory amplification:

- **Arena growth before an error (23 inputs).**
  - The names are 783 to 2,861 bytes. undname's bump arena (`bumpalo`, doubling chunks) reaches **2.1, 4.2 or 8.4 MB** before the parse fails.
  - The worst per byte is a 783-byte name that holds 4.2 MB, 5,357 bytes per input byte, and then fails with `tried to access a backref that does not exist`.
  - The 2,048-node cap bounds the number of nodes, not their bytes, so it does not bound this.
- **Output amplification by back-references (2 inputs).** undname has no output cap.
  - A 2,567-byte name renders to **1,037,066 bytes (404×)**, with a 9.6 MB peak and 7.2 ms.
  - A 2,689-byte name renders to 367,586 bytes.
  - The wrapper's 65,536-byte cap only applies after the crate has built the string.
  - msvc-demangler has the same shape of name capped *inside* its serializer (`demangle_with_output_limit`, task H1).

Both are bounded — nothing grew past 10.8 MB allocated or 10 ms. Neither is linear in the input: they sit 2 to 8 times over the oracle's memory bound. Both are the patch's job:

- an output limit inside undname's writer;
- a byte budget on the arena, or a node cap scaled to the input length.

**Supplementary.** The hostile corpus (above) and the synthetic probes found no other failure. A raw fuzz target with no cap on a 1 MiB stack (`undname_raw.rs`) is built but was not run. The probes already show where the raw crate overflows (`PEA`×10,000 and function-pointer or local-scope nesting past 15 KB), and rdex never calls it that way.

## Maintenance cost of undname

### `unsafe`

undname has 11 `unsafe` blocks. The 12th mention is the lint `#![deny(clippy::undocumented_unsafe_blocks)]`. Every block carries a `SAFETY:` comment. Each is a local, provable invariant, and each has a safe replacement whose cost is a bounds check.

| # | where | operation | relies on | sound? |
|---|---|---|---|---|
| 1 | `cache.rs:331` | `NonMaxUsize::new_unchecked(id)` | `id` < `usize::MAX`; nodes are capped at 2,048 | yes |
| 2 | `demangler.rs:271` | `String::from_utf8_unchecked(buffer)` | `buffer` was just `clear()`ed, so it is empty | yes |
| 3–4 | `demangler.rs:953`, `:997` | `chars().next_back().unwrap_unchecked()` | the string came from `try_consume_str` of non-empty literals (`$1`/`$H`/`$I`/`$J`, `$F`/`$G`, `F`/`G`) | yes |
| 5 | `demangler.rs:1107` | `ArrayVec::push_unchecked` | `!is_full()` is checked in the same `if` | yes |
| 6 | `demangler.rs:1417` | `lookup.get_unchecked(i)` | `i` ∈ 0..36: the character is an ASCII digit or an uppercase letter | yes |
| 7–9 | `demangler.rs:2105`, `:2122`, `:2139` | `LOOKUP.get_unchecked(c - b'0'/b'a'/b'A')` | the matching `is_ascii_digit`/`lowercase`/`uppercase` arm | yes |
| 10 | `demangler.rs:2256` | `char::from_u32_unchecked(c)` | `c` ∈ 0x20..=0x7E, checked in the arm | yes |
| 11 | `mangled_string.rs:162` | `first_char().unwrap_unchecked()` | `len_chars() == 1`, checked just before | yes |

- **Miri.** `cargo +nightly miri test --lib` on a copy of the crate ran 31 tests: 31 passed, 0 failed, in 257.9 s. Miri reported no undefined behaviour. Miri runs all 11 blocks; none is FFI.
- **The dependencies' `unsafe`** is not audited here. `bumpalo` is an arena allocator; `smallvec`, `arrayvec` and `nonmax` are small and widely used.
- **Recommendation for the vendored copy.** Replace the 11 blocks with their safe forms. That keeps the vendored crate under `forbid(unsafe_code)` and costs nothing measurable, since each is a bounds check or an `expect` on an invariant already proven. The other way is an `#[expect(unsafe_code, reason = …)]` per block under the 2026-09-23 rule; the blocks meet its bar for soundness but not the "required or measured" test.

### Dependencies, in rdex's publishable shape

`--no-default-features --features serde`. The comparison was run on a copy of the workspace at `d3235c2` with `undname = "=2.1.2"` added:

| | crates |
|---|---|
| rdex's publishable tree today | 73 |
| with undname | 80 |

The seven new crates: `undname` 2.1.2, `arrayvec` 0.7.8, `bumpalo` 3.20.3, `nonmax` 0.5.5, `smallvec` 1.16.1, `thiserror` 1.0.69 and `thiserror-impl` 1.0.69. The last two are a second major version beside rdex's `thiserror` 2.0.20.

`cargo deny check licenses advisories bans` (0.20.2, the repository's `deny.toml`):

- **As is:** `licenses FAILED`. `undname`'s `Apache-2.0 WITH LLVM-exception` is not in the allow list.
- **With `"Apache-2.0 WITH LLVM-exception"` added to `[licenses] allow`:** `advisories ok, bans ok, licenses ok`. `thiserror` and `thiserror-impl` are then only reported as duplicate warnings.
- **When vendored:** the vendored crate would drop `thiserror` 1 for hand-written `Display`, which removes the duplicate.

### MSRV and edition

- Edition 2021.
- No `rust-version` is declared. It builds (`cargo +1.93.0 check`) on the oldest toolchain installed here, and rdex's MSRV is 1.98.
- The highest dependency `rust-version` is bumpalo's 1.71.1.

### Upstream activity (`gh`, read only)

- **Last release:** v2.1.2, 2024-10-07. The last push was the same day; there are 8 releases in all.
- **Open issues (2), both opened 2025-04-29 and unanswered:**
  - #2 "Port llvm/llvm-project#134483": stricter wide string literals.
  - #3 "Port llvm/llvm-project#100830": `__ptrauth`.
- **Closed issues (3):** #1, binary size; #4, `InvalidFunctionClass` on a bare type, closed 2025-06-24; #5, `extern "C"`, closed 2025-09-02. The maintainer still answers issues but has not released in nearly two years.
- **Repository:** 20 stars, not archived.
- **Consequence:** fixes flow from LLVM's `MicrosoftDemangle.cpp`, not from the crate. A vendored copy should track LLVM, not the crate.

### Licence

- **The licence.** undname is `Apache-2.0 WITH LLVM-exception`. rdex is `MIT OR Apache-2.0`.
- **Compatible.** Apache-2.0 code may be included in and distributed with an MIT-or-Apache work. The LLVM exception only waives the attribution requirement for embedded object code.
- **As a vendored crate:**
  - it keeps its own licence and `LICENSE` file;
  - modified files must say so (Apache §4(b)), which the `rdex.patch` markers already do;
  - there is no `NOTICE` file to carry.
- **In rdex's own crate:** code copied into rdex's own crate would have to carry the Apache licence for those files. That is another reason to keep it as a vendored crate, the `vendor/msvc-demangler` shape.

## What task DEMANGLE-UNDNAME should carry (the patch, sized)

1. **Bounds**, each pinned by the fuzz artifacts in `<evaluation-dir>/fuzz/artifacts`:
   - a depth counter, like the H1 counter;
   - an **output limit inside the writer**, so the 404× back-reference expansion stops at `MAX_DEMANGLED_LEN` before it is built;
   - an **arena byte budget or a node cap scaled to the name**, so peak memory falls under 256·n + 1 MiB. Today one 783-byte name holds 4.2 MB.

   Keep the 4,096-byte cap and the own stack in the wrapper.
2. **Function classes:** `FC_Virtual` for `G`/`H`. Two lines, pinned by `??_E…G7EAAPEAXI@Z`.
3. **vftable/vbtable:** keep every `{for …'s …}` component. Pin with `??_7CRemoteRenderTarget@@6BIRenderTarget@@CRenderTarget@@@`.
4. **Optional:**
   - `?Q` interface-qualified names (40);
   - `$$CF`/`$$CG` template-argument cv (47);
   - dropping `thiserror` 1;
   - replacing the 11 `unsafe` blocks.
5. **The oracle's `KNOWN_DISAGREEMENTS` changes.**
   - The 8 `_Binder` rows and the two MFC `_J`/`_K` rows close.
   - The `__unaligned` row closes too, since undname renders it.
   - What opens is the dbghelp-quirk classes above, each named.
   - The oracle's normaliser needs undname's separators: `, ` and `>>`.
6. **Declare the rendering break** for VectRE: `, `, `>>`, `*x`, `dtor`, and string-literal contents.

## Reproducing

The harness lives outside the repository for now: `<evaluation-dir>/eval` (a standalone crate) and `<evaluation-dir>/fuzz` (cargo-fuzz).

| step | command | output |
|---|---|---|
| corpus | `corpus.exe <evaluation-dir>/corpus` | reads the PDBs from the stores, or fetches them with `symchk`; writes one `.names` file per source, `manifest.tsv` and `modules.log` |
| compare | `compare.exe <evaluation-dir>/corpus <evaluation-dir>/out` | `summary.md`, the per-demangler `*-wrong-meaning.tsv` (every row, with its cause), `*-refusals.tsv`, and spelling samples |
| second reference | `llvmref.exe` | `llvm-ref.md`, `llvm-vs-host.txt` |
| reclassify | `reclassify.exe <wrong.tsv> [--show <cause> N]` | re-runs the cause recognisers without demangling again |
| probes | `robust.exe scale out.tsv`; `robust.exe hostile out.tsv <dirs>` | child processes |
| inspect | `probe.exe <name>…` | the three answers side by side |
| fuzz | `cargo +nightly fuzz run --fuzz-dir <evaluation-dir>/fuzz -a -s none undname <corpus> <evaluation-dir>/fuzz/seeds -- -fork=2 -max_len=4200 -max_total_time=1800 …` | |

Every build and run uses TEMP=TMP=`<evaluation-dir>/tmp`, `CARGO_INCREMENTAL=0` and target `<evaluation-dir>/target`.

## Appendix: per source

A name dbghelp refuses is excluded from that source's percentages. "Same meaning" is exact + spelling-only.

| source | names | dbghelp refused | msvc exact mod `__ptr64` | msvc same meaning | msvc wrong | msvc refused | undname exact mod `__ptr64` | undname same meaning | undname wrong | undname refused |
|---|---|---|---|---|---|---|---|---|---|---|
| rtti-uiautomationcore | 448 | 0 | 100.00% | 100.00% | 0 | 0 | 98.66% | 100.00% | 0 | 0 |
| pdb-uiautomationcore | 29194 | 1057 | 61.95% | 82.27% | 1481 | 3507 | 35.32% | 99.96% | 8 | 4 |
| rtti-windows.ui.xaml | 415 | 0 | 97.35% | 98.07% | 8 | 0 | 78.80% | 100.00% | 0 | 0 |
| pdb-windows.ui.xaml | 192604 | 33 | 66.85% | 75.43% | 38568 | 8746 | 25.21% | 99.97% | 62 | 0 |
| tpi-windows.ui.xaml | 103345 | 2211 | 89.71% | 97.25% | 1818 | 960 | 50.32% | 100.00% | 0 | 0 |
| rtti-inputhost | 126 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-inputhost | 24789 | 0 | 69.20% | 79.13% | 3821 | 1352 | 32.32% | 99.97% | 7 | 0 |
| rtti-dbgeng | 112 | 0 | 100.00% | 100.00% | 0 | 0 | 98.21% | 100.00% | 0 | 0 |
| pdb-dbgeng | 46684 | 4 | 39.84% | 57.31% | 3073 | 16856 | 18.13% | 99.95% | 25 | 0 |
| rtti-textinputframework | 79 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-textinputframework | 7284 | 0 | 73.12% | 83.70% | 678 | 509 | 31.85% | 99.97% | 2 | 0 |
| rtti-dbghelp | 33 | 0 | 100.00% | 100.00% | 0 | 0 | 96.97% | 100.00% | 0 | 0 |
| pdb-dbghelp | 12907 | 0 | 50.14% | 63.68% | 737 | 3951 | 23.06% | 99.95% | 5 | 1 |
| rtti-windows.storage | 41 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-windows.storage | 77000 | 0 | 50.73% | 61.27% | 15218 | 14601 | 19.14% | 99.81% | 128 | 15 |
| rtti-propsys | 37 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-propsys | 6282 | 0 | 49.47% | 57.27% | 676 | 2008 | 22.33% | 99.97% | 2 | 0 |
| rtti-d3d11 | 16 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-d3d11 | 12099 | 0 | 58.15% | 90.42% | 690 | 469 | 21.53% | 99.83% | 18 | 3 |
| rtti-combase | 4 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-combase | 19600 | 121 | 56.59% | 73.65% | 2325 | 2808 | 24.98% | 99.91% | 15 | 2 |
| tpi-combase | 29145 | 903 | 87.31% | 96.13% | 779 | 314 | 47.23% | 100.00% | 0 | 0 |
| rtti-mfc140u | 892 | 0 | 98.43% | 99.89% | 0 | 1 | 88.23% | 100.00% | 0 | 0 |
| pdb-mfc140u | 25892 | 51 | 73.52% | 90.82% | 174 | 2199 | 47.81% | 99.97% | 8 | 0 |
| tpi-mfc140u | 10131 | 14 | 99.21% | 99.61% | 1 | 38 | 96.45% | 100.00% | 0 | 0 |
| rtti-mfc140u-x86 | 904 | 0 | 98.78% | 100.00% | 0 | 0 | 88.50% | 100.00% | 0 | 0 |
| pdb-mfc140u-x86 | 27020 | 99 | 76.65% | 91.13% | 152 | 2237 | 47.91% | 99.97% | 8 | 0 |
| tpi-mfc140u-x86 | 10185 | 14 | 99.28% | 99.64% | 1 | 36 | 96.49% | 100.00% | 0 | 0 |
| rtti-mshtml | 5 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-mshtml | 117832 | 0 | 67.26% | 81.31% | 4109 | 17913 | 33.13% | 99.94% | 63 | 5 |
| rtti-edgehtml | 91 | 0 | 100.00% | 100.00% | 0 | 0 | 95.60% | 100.00% | 0 | 0 |
| pdb-edgehtml | 159880 | 0 | 66.87% | 81.10% | 6788 | 23428 | 27.51% | 99.94% | 85 | 3 |
| rtti-d3d12 | 10 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-d3d12 | 710 | 0 | 58.45% | 82.54% | 22 | 102 | 42.54% | 99.86% | 1 | 0 |
| rtti-d3d12core | 53 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-d3d12core | 27228 | 0 | 38.30% | 72.35% | 528 | 7000 | 11.72% | 99.98% | 5 | 0 |
| tpi-d3d12core | 337 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| rtti-dxgi | 29 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-dxgi | 5829 | 0 | 52.31% | 66.19% | 357 | 1614 | 32.06% | 99.95% | 1 | 2 |
| rtti-d2d1 | 6 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-d2d1 | 24532 | 0 | 65.29% | 82.53% | 2046 | 2239 | 21.51% | 99.95% | 13 | 0 |
| rtti-dwrite | 31 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-dwrite | 7011 | 0 | 57.47% | 82.30% | 227 | 1014 | 25.12% | 99.97% | 2 | 0 |
| rtti-dcomp | 13 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-dcomp | 21207 | 0 | 64.67% | 77.13% | 3337 | 1514 | 31.41% | 99.88% | 11 | 14 |
| rtti-twinapi.appcore | 37 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-twinapi.appcore | 25822 | 0 | 59.14% | 67.52% | 5159 | 3227 | 17.53% | 99.90% | 25 | 1 |
| rtti-explorerframe | 24 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-explorerframe | 18726 | 0 | 68.06% | 77.76% | 1935 | 2230 | 37.59% | 99.93% | 14 | 0 |
| rtti-shell32 | 37 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-shell32 | 45945 | 0 | 63.06% | 73.17% | 6613 | 5715 | 34.33% | 99.79% | 94 | 4 |
| rtti-ole32 | 4 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-ole32 | 6862 | 2 | 69.11% | 84.52% | 465 | 597 | 28.31% | 99.68% | 22 | 0 |
| tpi-ole32 | 13809 | 616 | 90.61% | 97.74% | 239 | 59 | 76.36% | 100.00% | 0 | 0 |
| rtti-windowscodecs | 1 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-windowscodecs | 8548 | 0 | 63.93% | 69.02% | 1401 | 1247 | 33.36% | 100.00% | 0 | 0 |
| rtti-msxml6 | 0 | 0 | 0.00% | 0.00% | 0 | 0 | 0.00% | 0.00% | 0 | 0 |
| pdb-msxml6 | 15767 | 545 | 67.06% | 72.45% | 2004 | 2190 | 39.46% | 99.88% | 18 | 0 |
| tpi-msxml6 | 13206 | 17 | 84.01% | 91.75% | 322 | 766 | 76.47% | 99.97% | 4 | 0 |
| rtti-jscript9 | 16 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-jscript9 | 24956 | 9 | 64.69% | 72.84% | 5324 | 1451 | 25.35% | 99.88% | 8 | 21 |
| rtti-chakra | 21 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-chakra | 41271 | 9 | 58.35% | 67.66% | 10784 | 2561 | 20.05% | 99.92% | 18 | 15 |
| rtti-mfcore | 3 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-mfcore | 12647 | 0 | 58.74% | 62.92% | 964 | 3726 | 32.52% | 99.96% | 5 | 0 |
| rtti-dwmcore | 17 | 0 | 94.12% | 100.00% | 0 | 0 | 94.12% | 100.00% | 0 | 0 |
| pdb-dwmcore | 17006 | 0 | 65.09% | 87.56% | 1201 | 914 | 28.93% | 99.76% | 40 | 0 |
| rtti-msctf | 8 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-msctf | 8143 | 0 | 66.83% | 80.02% | 576 | 1051 | 39.40% | 99.99% | 1 | 0 |
| rtti-gdiplus | 0 | 0 | 0.00% | 0.00% | 0 | 0 | 0.00% | 0.00% | 0 | 0 |
| pdb-gdiplus | 5365 | 0 | 71.13% | 88.03% | 208 | 434 | 34.22% | 99.87% | 7 | 0 |
| rtti-windows.ui.xaml.controls | 227 | 0 | 98.68% | 100.00% | 0 | 0 | 99.12% | 100.00% | 0 | 0 |
| pdb-windows.ui.xaml.controls | 55533 | 0 | 74.77% | 92.43% | 1299 | 2903 | 13.36% | 99.99% | 3 | 0 |
| rtti-cdp | 3577 | 0 | 97.57% | 98.94% | 34 | 4 | 62.01% | 100.00% | 0 | 0 |
| pdb-cdp | 49601 | 0 | 63.39% | 83.87% | 1527 | 6473 | 30.56% | 99.95% | 25 | 0 |
| rtti-windows.cloudstore | 90 | 0 | 92.22% | 100.00% | 0 | 0 | 91.11% | 100.00% | 0 | 0 |
| pdb-windows.cloudstore | 20979 | 14 | 60.75% | 83.06% | 1537 | 2014 | 19.70% | 99.98% | 4 | 0 |
| rtti-msvcp140 | 100 | 0 | 100.00% | 100.00% | 0 | 0 | 53.00% | 100.00% | 0 | 0 |
| pdb-msvcp140 | 2713 | 26 | 56.53% | 90.06% | 75 | 192 | 19.20% | 98.55% | 39 | 0 |
| tpi-msvcp140 | 1294 | 92 | 96.59% | 100.00% | 0 | 0 | 67.64% | 100.00% | 0 | 0 |
| rtti-coremessaging | 17 | 0 | 100.00% | 100.00% | 0 | 0 | 100.00% | 100.00% | 0 | 0 |
| pdb-coremessaging | 8430 | 0 | 73.48% | 87.76% | 294 | 738 | 36.13% | 100.00% | 0 | 0 |
| rtti-wininet | 0 | 0 | 0.00% | 0.00% | 0 | 0 | 0.00% | 0.00% | 0 | 0 |
| pdb-wininet | 6516 | 0 | 68.86% | 78.82% | 104 | 1276 | 39.29% | 99.97% | 2 | 0 |
| upstream-equivalence | 1094 | 7 | 58.42% | 73.87% | 125 | 159 | 26.40% | 95.68% | 11 | 36 |
| llvm-cases | 1207 | 29 | 72.84% | 84.72% | 65 | 115 | 32.34% | 91.34% | 45 | 57 |
| **all PDB `?` names (distinct)** | 1084133 | 1948 | 64.01% | 77.85% | 119084 | 120605 | 26.51% | 99.93% | 690 | 87 |
| **all `.?A` descriptors, image strings and PDB type unique names (distinct)** | 136327 | 3707 | 90.06% | 97.09% | 2223 | 1637 | 50.54% | 100.00% | 4 | 0 |
| **overall (distinct)** | 1221711 | 5684 | 66.86% | 79.96% | 121382 | 122364 | 29.14% | 99.92% | 750 | 180 |

## Addendum: the fork, `rdex-undname` 0.1.0 (task DEMANGLE-UNDNAME, 2026-09-28)

Measured through `rdex::demangle::msvc` as rdex ships it (a `.?A` descriptor read with `Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR`, `max_output` = `MAX_DEMANGLED_LEN`), on the same corpus and the same dbghelp copy (10.0.28000.2526), judged by the same spelling rules, which now live in `rdex/tests/demangle_oracle/spelling.rs`. One release run, 35.6 s.

| population | names | dbghelp answers | exact | exact mod `__ptr64` | spelling-only | same meaning | wrong | refused | dbghelp refuses, rdex answers |
|---|---|---|---|---|---|---|---|---|---|
| all | 1,221,711 | 1,216,027 | 141,647 | 354,396 | 861,121 | **1,215,517 (99.958%)** | **366** | **144** | 1,162 |
| `?` symbols | 1,085,384 | 1,083,407 | 79,966 | 287,373 | 795,528 | 1,082,901 (99.953%) | 362 | 144 | 1,162 |
| `.?A` descriptors | 136,327 | 132,620 | 61,681 | 67,023 | 65,593 | 132,616 (99.997%) | 4 | 0 | 0 |

Against undname 2.1.2 in the headline above: 750 wrong in meaning become 366 (the 335 `G`/`H` thunks and the 46 vftable paths are fixed, the 3 garbled bare template names render), and 180 refusals become 144 (the 36 bare `?$Name@args` type-stream names render). What is left is named, cause by cause, in `wrong-meaning.tsv`; the largest classes are dbghelp's cv-qualifier and layout quirks (270 names) and refusals of LLVM's own invalid inputs.

- **Equivalence to the release.** Over the whole corpus the fork differs from undname 2.1.2 on 423 names, every one in a named class; `vendor/undname/tests/upstream_equivalence.rs` is the standing subset (12,638 names, each class's count pinned).
- **Speed.** About 3.7% slower than 2.1.2 over the corpus, the price of the bounds (`<fork-work-dir>/evidence/fix1-speed-abab.txt`); accepted.
- **Fuzz.** 19.1 million inputs in the rdex oracle shape, 0 findings (`<fork-work-dir>/fuzz`); the 25 memory-bound findings of this evaluation's run are regressions in `vendor/undname/tests/hostile/` and `rdex/tests/fuzz_regressions/demangle/`.

### Re-running

The harness is in the repository now: `rdex/examples/demangle_eval.rs`, behind `cargo xtask demangle-eval`. The corpus is not; it is built by `<evaluation-dir>/eval`'s `corpus.exe` (table above) from PDBs a symbol store serves.

| step | command | output |
|---|---|---|
| full run | `cargo xtask demangle-eval --corpus <evaluation-dir>/corpus --out <dir>` | the table above (with the phase C exact-text column), printed and in `<dir>\summary.md`; `residual.tsv` with every row that is not exact, its kind and who is right; `wrong-meaning.tsv` and `refusals.tsv` by meaning |
| the gate's sample | `cargo xtask demangle-eval --corpus <evaluation-dir>/corpus --write-sample rdex\tests\demangle_oracle` | `sample.names` (49,992 names, stratified: every row that differs from dbghelp's text or that rdex refuses, up to 300 per label of the others, the exact rows spread over their constructs) and `known.tsv` (`kind \t label \t digest \t name` for each name that is not exact; the label says who is right); prints the FNV-1a digest the gate leg pins |
| the gate's leg | `RDEX_REQUIRE_DEMANGLE_ORACLE=1 cargo test -p rdex --test demangle_host_oracle` | `compare::msvc_eval_sample_agrees_with_undecoratesymbolname`, about 8 s: a disagreement the sample does not name, or a named one that no longer happens, is red |

A different dbghelp is chosen with `RDEX_DBGHELP`, as for the oracle. The run exits non-zero without the corpus or without dbghelp.

### Coverage: what real names reach (llvm-cov, 2026-09-28)

`-C instrument-coverage` build of the fork (`<fork-work-dir>/cov`), driven over the corpus's 1,220,460 real names (the `pdb-`, `rtti-` and `tpi-` sources; the LLVM and upstream test inputs left out) the way `rdex::demangle::msvc` calls it, then over `cargo test -p rdex-undname`.

- Real names run 2,870 of the crate's 3,406 instrumented lines (84.3%). Of the 536 they do not, the crate's tests ran 306 before phase B and 337 after it.
- The grammar paths neither reached were given tests (`vendor/undname/tests/unreached_paths.rs`, each name checked against dbghelp): the far vtordisp thunks `$1`/`$3`/`$5`; `__clrcall` (`M`/`N`) and `__eabi` (`O`/`P`), and the Swift conventions, in both spellings; `__restrict`/`__unaligned` under `NO_LEADING_UNDERSCORES`; the `?__A`, `?__B`, `?__D`, `?__H`, `?__I` intrinsics; a hidden local static guard (`4IA`); string literals with a control byte, no bytes, two zero bytes, and a wide one. Every function class letter is pinned in `dbghelp_fixes.rs`.
- It found one defect: `?__I` rendered `managed vector vbase copy constructor iterator` (LLVM's table), where dbghelp has `managed vector copy constructor iterator` (the vbase one is `?__H`). Fixed, red first. It found one kept difference: dbghelp prints a hidden guard's type (`unsigned int`), LLVM never does.
- The 199 lines still unrun: 120 in functions nothing calls (generic downcasts and trait impls the output walk never dispatches to, kept from upstream), 19 refusals of malformed input and 6 allocation-failure propagations, and 54 others that are defensive branches, trait impls (`Default`, `From`), or the thunk arms of the signature output (a thunk is never a nested type). `<fork-work-dir>/cov/gaps2-classified.tsv` lists each line.

### Mutation (cargo-mutants, 2026-09-28/29)

`cargo mutants -p rdex-undname` with the crate's tests: 1,226 mutants in 3 h 01 min (one job): 688 caught, 178 missed, 360 unviable. Each survivor was then applied to a copy of the crate and run through the gate's dbghelp sample leg (stage 2): 8 more killed. Tests written for the survivors on reached paths (`tests/mutation_survivors.rs`: every bound admits exactly its limit and refuses one under; the reported usage; parameter back-references; string-literal counts and width guesses; the documented defaults) and the coverage tests killed 64 more.

**760 of 866 viable mutants caught (87.8%).** The 106 left are each argued in `vendor/undname/mutants.recorded`: 55 are `|` → `^` on disjoint bit flags (equivalent), 31 are in code nothing calls, and the other 20 are equivalent or unobservable (a flag never printed, a field never read, a count that cannot cross the line it decides) or a boundary only a step order the tests cannot choose would show.

The coverage and mutation figures above are of the fork at phase B (`fb7923cd`); the phase C output style below was not in them.

## Addendum: phase C, dbghelp's spelling (task DEMANGLE-UNDNAME, 2026-09-29)

The controller's ruling (via the reframing skill): the fork gets an output style, `undname::OutputStyle::{Dbghelp, Llvm}`, a bit of the output flags; `Dbghelp` is the default and is what rdex uses, `Llvm` is phase B's output byte for byte. The parse, the limits and the budgets are the same in both; each difference is a named rule in the output code, pinned by `vendor/undname/tests/dbghelp_style.rs` with dbghelp's text. The fork README's "Output style" table lists the rules.

**Exact agreement with dbghelp.** "Exact" is `UnDecorateSymbolNameW(UNDNAME_COMPLETE)`'s text with its ` __ptr64` tokens dropped (dbghelp 10.0.28000.2526 has no flag that drops them), byte for byte.

| rdex's MSVC rendering | full corpus: exact / dbghelp answers | the gate's sample |
|---|---|---|
| phase B (`OutputStyle::Llvm`) | 354,396 / 1,216,027 (29.14%) | — (judged by the spelling rules) |
| phase C (`OutputStyle::Dbghelp`) | **1,215,600 / 1,216,027 (99.965%)** | **48,965 / 49,992 (97.95%; the sample holds every residual name on purpose)** |

The falsifier (below 95% without per-name special-casing) did not fire. The steps on the way, over the corpus: separators and `> >` 61.8%; pointer blanks, value and pointer cv, `this` qualifiers, thunks, RTTI, string literals 98.1%; function pointers, arrays, extern "C", conversion operators, the guard's quote 99.25%; stacked operators on a function pointer, dynamic initializers 99.95%; calling-convention blanks, `operator ""`, `__restrict` order, function-pointer returns, Swift names, hidden guards, descriptors after the whole type 99.965%.

What is left, 427 names, each in the gate's `known.tsv` with who is right (`residual.tsv` of a full run):

| kind | who is right | names |
|---|---|---|
| differs | rdex: dbghelp reads the trailing pointee cv as the variable's own (`const int* p1`, `?p1@@3PEBHEB`, is `int const * const p1` in dbghelp) and drops the pointer's own; cl.exe witnesses it (`vendor/undname/tests/compiler_witness.rs`), as LLVM's `ms-basic.test` and the table at the top of this document do | 243 |
| differs | rdex: a pointer's cv is its letter (Q/R/S) on a return value, array element or template argument; dbghelp drops it | 29 |
| differs | no verdict: blank placement dbghelp gives `(__stdcall** __thiscall` and nothing else | 5 |
| differs | rdex: `?IJ@` local-scope numbers (4), an empty pack (1), calling convention `C` (1) | 6 |
| rdex refuses | dbghelp: `$$CF` qualifiers, `?Q` COM interface names and the like | 87 |
| rdex refuses | rdex: LLVM's own invalid-manglings.test inputs | 57 |

**How much changes for a consumer**, against the msvc-demangler era's rendering (main `66b6f2f`'s vendored crate through the rdex wrapper of that time, mirrored from DEMANGLE-EVAL's harness; `<fork-work-dir>/churn`):

| population | Dbghelp style (phase C) | Llvm style (phase B) |
|---|---|---|
| all names | 402,885 of 1,221,711 (32.98%) | 832,713 (68.16%) |
| `?` symbols | 389,701 of 1,085,384 (35.90%) | 769,511 (70.90%) |
| `.?A` descriptors (the RTTI class-name strings) | 13,184 of 136,327 (9.67%) | 63,202 (46.36%) |

The Dbghelp-style changes are mostly the names msvc-demangler rendered wrong or refused (20% of the corpus, above) and its `uint64_t` and `destructor` spellings of a few constructs; a class name changes where msvc-demangler was wrong or wrote a different blank.

**The cost of the style**, one release build, the corpus's 1,221,711 names, the fork before phase C (`base`), and after it in each style, interleaved in rotating order, 15 rounds (`<fork-work-dir>/style/speed-phaseC.txt`): median per-round ratio to `base`, **Dbghelp +2.4%, Llvm +0.4%** (medians 3.022 s base, 3.126 s Dbghelp, 3.040 s Llvm). The host was not idle; single rounds moved by up to 40%. The existing criterion bench (`vendor/undname/benches/comparison.rs`, now with an Llvm-style group) is not interleaved and on this host put the two styles within its own noise (`<fork-work-dir>/style/bench-phaseC.txt`).

`OutputStyle::Llvm` against phase B's output, over the whole corpus with no flag and with each of the ten output flags alone: 13,438,821 of 13,438,821 renderings identical (`<fork-work-dir>/style`, `llvmdiff`, after review round 2's fix; `llvmdiff-flags.txt`). The first claim here, "1,221,711 of 1,221,711", came from the same harness with no flag only, and missed a difference under `NO_MS_KEYWORDS` (98 of 1,199,120 of the reviewer's checks) that the fix removes. The equivalence test now holds the Llvm style to undname 2.1.2 under every flag and every pair of flags (`the_llvm_style_is_the_release_under_every_flag`, 70,545 checks).

**What judges what (controller ruling, review round 2).** A meaning verdict comes from a compiler witness: cl.exe's mangling of a declaration whose meaning is known (`cargo xtask demangle-witness`, `vendor/undname/tests/witness/`). dbghelp judges spelling only. The 243-name class above was labelled "dbghelp right" in phase C on dbghelp's word; cl.exe says the opposite, and the label is now "rdex right". So rdex agrees with dbghelp on meaning except where dbghelp is wrong (272 names, compiler-witnessed where tested: `compiler_witness.rs` holds 21 cl.exe manglings, covering the 243-name class and the return-value and template-argument shapes of the 29).

**What the digests cover.** `known.tsv`'s digests (review M1) pin the default style's renderings only, which is what rdex ships; `OutputStyle::Llvm` is covered by the equivalence test against undname 2.1.2 (every flag and pair), not by a digest.

**Mutation of the style.** `cargo mutants --in-diff` over the phase C change of `vendor/undname/src`: 143 mutants, 125 caught, 8 unviable, 10 missed; tests written for the ten (`tests/dbghelp_style.rs`) caught 8 more. One of the two recorded as equivalent was not (review round 2: `derived.rs:542`, `&&` to `||`, moves the class of a member pointer to a function pointer); `dbghelp_style.rs` pins that name and the mutant is caught: **134 of 135 viable (99.3%)**, the one left argued as equivalent in `vendor/undname/mutants.recorded`.
