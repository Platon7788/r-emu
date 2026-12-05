# rdex-undname

rdex's MSVC demangler. It is a **hard fork** of
[`undname` 2.1.2](https://crates.io/crates/undname/2.1.2), which rdex owns and
maintains; it is not a vendored release with a patch on top.

```rust
use undname::Flags;
let result = undname::demangle("?world@@YA?AUhello@@XZ", Flags::default()).unwrap();
assert_eq!(result, "struct hello __cdecl world(void)");
```

## Version

`rdex-undname` is a new crate with its own version line, starting at 0.1.0.
It began as undname 2.1.2 and is synced to LLVM `llvmorg-23.1.2` (below).

## Provenance

| | |
|---|---|
| upstream crate | `undname` 2.1.2 on crates.io, released 2024-10-07 |
| upstream repository | <https://github.com/Ryan-rsm-McKenzie/undname-rs>, commit `71be2724c70a6eb7dd71ab1b02e9a1e8cdde8bb3` (the release's `.cargo_vcs_info.json`) |
| upstream author | Ryan McKenzie |
| what it ports | LLVM's `llvm/lib/Demangle/MicrosoftDemangle.cpp` and `MicrosoftDemangleNodes.cpp` (the engine behind `llvm-undname`) |
| LLVM base commit | `4985f25ffcc4735c36967fcdbd5d46e009b25827` (2024-05-31), the commit upstream's readme links |
| synced to | LLVM `llvmorg-23.1.2` (2026-09-22): every change to the demangler between the base and that tag is ported or recorded as not applying (below) |
| licence | Apache-2.0 WITH LLVM-exception, the same as LLVM's; `LICENSE` is upstream's file, unchanged |

The upstream readme is `README.upstream.md` and the upstream manifest is
`Cargo.toml.upstream`, both unchanged. The first commit of this fork's history
is the 2.1.2 release byte for byte, as the cargo registry unpacks it.

## Why it was forked

Task DEMANGLE-EVAL (2026-09-28) measured the two Rust MSVC demanglers on
1,221,711 real names against dbghelp's `UnDecorateSymbolName`. `undname` 2.1.2
had the same meaning as dbghelp on 99.92% of them; `msvc-demangler`, which rdex
used until then, on 79.96%. The owner chose `undname`.

It is forked rather than depended on because:

- **Upstream is dormant.** The last release is 2024-10-07, and the two
  port-from-LLVM issues opened in 2025-04 are unanswered.
- **rdex demangles hostile names**, and the release has no recursion-depth
  limit, no cap inside its output writer, an arena that grows without a
  budget, and super-linear paths. rdex needs each of those bounded, by a named
  rule, inside the crate.
- **The evaluation found defects** that dbghelp and LLVM both disagree with,
  and LLVM has fixed some of them since the port's base.

## Where fixes come from now

LLVM, not the crate. `MicrosoftDemangle.cpp` is maintained and tested
upstream in LLVM; this fork follows it. A change in LLVM's demangler since the
base commit is ported here as its own change, with the LLVM commit named and a
test from LLVM's `llvm/test/Demangle/ms-*.test` where it has one, or recorded
as not applying, with the reason. A fix that does not come from LLVM (a bound,
or a correction measured against dbghelp) says so, names the evidence it rests
on, and carries its own test.

## Output style

The parse is one; the spelling of what it renders is a choice, `OutputStyle`,
a bit of the flags (`Flags::LLVM_STYLE`, set with `Flags::with_style`). The
output code alone reads it: no parser change, no global state, the limits and
budgets the same in both.

- **`OutputStyle::Dbghelp`, the default, and what rdex uses.**
  `UnDecorateSymbolName(UNDNAME_COMPLETE)`'s text, the text WinDbg and dumpbin
  show, without the ` __ptr64` dbghelp writes after each 64-bit pointer. Over
  DEMANGLE-EVAL's 1,221,711 names, 1,215,600 of the 1,216,027 dbghelp answers
  are its text exactly (99.965%); the rest are named, with who is right, in
  `docs/demangle-eval-2026-09.md` and in rdex's gate sample.
- **`OutputStyle::Llvm`.** Today's LLVM spelling, byte for byte the output
  before the style existed: over the whole corpus with no flag and with each
  of the ten output flags alone, 13,438,821 renderings identical; the
  equivalence test holds it to 2.1.2 under every flag and every pair of
  flags (70,545 checks). LLVM's own tests (`tests/llvm.rs`), upstream's (`src/tests.rs`)
  and the equivalence test against 2.1.2 run in it.

Each difference is a named rule in the output code, pinned by
`tests/dbghelp_style.rs` with dbghelp's text (10.0.28000.2526):

| rule | Llvm | Dbghelp |
|---|---|---|
| arguments and template arguments | `f(int, int)` | `f(int,int)` |
| nested template closers | `A<B<int>>` | `A<B<int> >` |
| pointer and reference operators | `int **`, `int *x` | `int * *`, `int * x` |
| a value's cv, a pointer's cv | `<int const>`, `int const *`, `int *const`, `char *const __restrict` | `<int const >`, `int const *`, `int * const`, `char * __restrict const` |
| inside a function pointer | `(__cdecl *)`, `(__cdecl *const)` | `(__cdecl*)`, `(__cdecl*const)`, `(__cdecl**)`, `(__thiscall S::*)`, `(__cdecl*__cdecl f(void))` |
| `this` qualifiers | `(void) const`, `(void) &` | `(void)const` (64-bit), `(void)const ` (32-bit), `(void)& ` |
| special member names | `` `scalar deleting dtor' `` | `` `scalar deleting destructor' ``, `` `eh vector ...' `` |
| thunks | `[thunk]: public: ... `adjustor{8}'(void)` | `[thunk]:public: ... `adjustor{8}' (void)`, `vtordisp{4294967292,0}`, `` `vcall'{8,{flat}}' }' `` |
| RTTI | `(0, -1, 0, 64)`, `int `RTTI Type Descriptor'[]` | `(0,-1,0,64)`, `int [0] `RTTI Type Descriptor'` |
| string literals | their contents | `` `string' `` |
| array bounds | `unsigned char[]` | `unsigned char [0]` |
| local names | `` `extern "C" f' ``, `local static guard'{2}` | `` `f' ``, `local static guard'{2}'`, `unsigned int` before a hidden guard |
| dynamic initializers | ``dynamic atexit destructor for '`f'::`2'::x'' `` | `` `f'::`2'::`dynamic atexit destructor for 'x'' `` |
| conversion operators | `public: int __cdecl S::operator int(void)` | `public: __cdecl S::operator int(void)` |
| operator names, conventions | `operator ""_deg`, `__attribute__((__swiftcall__))` | `operator "" _deg`, `__swift_1` |

The differences dbghelp keeps and this style does not follow are meaning,
not spelling, and dbghelp is wrong in them: it reads a pointer variable's
trailing pointee cv as the variable's own and drops the pointer letter's own
(Q/R/S) — `int const * const p1` for `const int* p1` (`?p1@@3PEBHEB`), `int *
p2` for `int* const p2` (`?p2@@3QEAHEA`), which `tests/compiler_witness.rs`
holds to cl.exe's manglings — and it drops a return value's; it reads calling
convention `C` as `__preserve_none` and misreads `?IJ@` local-scope numbers.
A meaning verdict comes from a compiler witness; dbghelp judges spelling only. `rdex/tests/demangle_oracle/known.tsv` names each, with who is
right.

## What changed from 2.1.2

Every change is its own commit in the fork's history, each with its
measurement. Rendering differs from 2.1.2 only in the classes below (in
`OutputStyle::Llvm`; the default style is above); over
DEMANGLE-EVAL's 1,221,711 real names that is 422 names, every one in a named
class (the equivalence harness, `<fork-work-dir>/eval` in phase A). The standing
subset is `tests/upstream_equivalence.rs`: 12,638 of those names, the 422 and
every 100th of the rest, run through this crate and through the pristine
release (the dev-dependency `undname_upstream`, `=2.1.2`), each class's count
pinned.

### Rendering

| change | source | names in the corpus |
|---|---|---|
| a private adjustor thunk (function class `G`/`H`) is `virtual`, as `O`/`P`/`W`/`X` are | dbghelp; clang's `MicrosoftMangle.cpp` emits `G` only for virtual functions | 335 |
| a vftable/vbtable keeps its whole `{for `A's `B'}` path | LLVM `3641e269b0fd`, `a1f0fe140a0e` | 46 |
| a bare `?$Name@<arguments>` type-stream name renders as `Name<arguments>` | dbghelp | 36 refused before, 3 garbled |
| a wide string literal with an odd or overrun byte count is refused | LLVM `d4c16424cf29` | 0 (2 LLVM invalid inputs refused one step earlier) |
| `__ptrauth(key, address, extra)` after a pointer's qualifiers | LLVM `a3283a92aea1` | 0 |
| an array type's RTTI descriptor takes the `$$B` array marker (`??_R0$$BY0A@H@8`, `.$$BY0A@H`), which LLVM accepts only in a template argument | dbghelp; rdex's RTTI reader finds these for thrown and caught array types | 0 (refused before) |
| `?__I` is the `managed vector copy constructor iterator` (LLVM's table says `vbase`, the name of `?__H`'s function) | dbghelp | 0 |
| a name refused by a bound (below) | rdex | 0 |

Differences from dbghelp that are kept, and named:

- **`extern "C"` for function class `9`** (a local static of an `extern "C"`
  function, `?x@?1??f@@9@9`). LLVM prints `extern "C"`, and its own test
  pins it (`ms-mangle.test:280`); dbghelp prints nothing. One corpus name.
- **Calling convention `C`** is `__pascal`, as in LLVM (`ms-windows.test:20`)
  and in clang's mangler, which emits `V` for `__preserve_none`. dbghelp
  10.0.28000 reads `C` as `__preserve_none`. One corpus name (an LLVM input).
- **A hidden local static guard has no type.** A guard that is not visible
  (`??_B?1??f@@YAXXZ@4IA`) is printed without the `unsigned int` dbghelp
  puts before it, as LLVM prints every guard. No corpus name; found by the
  phase B coverage run, pinned in `tests/unreached_paths.rs`.

And one difference from LLVM: `` `default constructor closure' ``, which
undname 2.1.2 already printed as dbghelp does, where LLVM prints `` `default
ctor closure' ``. `tests/llvm.rs` lists each LLVM check the fork answers
differently, with its reason.

### New API (additive)

- `Flags::NO_VOID_PARAMETER`, `Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR`
  (LLVM `c0ddc3c5ce0e`). The second prints a `.?A` descriptor, or its
  `??_R0` symbol, as its type alone.
- `Limits` and `Usage`, `demangle_with_limits`, `demangle_into_measured`,
  `Error::is_limit`, and the errors below. `Error` derives `Clone`, `PartialEq`
  and `Eq`; upstream's `Error::Io` and `Error::MaliciousInput` are gone (a
  refusal raised inside the writer is the refusal itself; the node cap is
  `NodeLimit`). `demangle` and `demangle_into` run
  under `Limits::DEFAULT`.
- `demangle_with_ast` and the module `ast` (task DEMANGLE-SIG): the
  rendering, byte for byte `demangle_with_limits`'s, and then a read-only,
  borrowed view of the tree it was rendered from, for a caller that builds
  its own structure (rdex's `demangle::msvc_structured`). The view is the
  parser's tree: a named identifier says where its text came from
  (`ast::NameOrigin`: the mangled name, a special symbol's fixed name, an
  anonymous namespace with its key, a local scope with its symbol, or the
  remembered rendering of a back-referenced template name with the name it
  was rendered from), and the parse says what it read and dropped
  (`ast::Dropped`: an `auto` template argument's type) and what it left
  unread (`ast::Parse::unconsumed`, task R28: the input after the end of
  the name, `_SEH` in `?f@@YAXXZ_SEH`, whose rendering is the name's, as
  LLVM's `microsoftDemangle` renders it and reports `NMangled`; dbghelp
  refuses such an input). A walk over the view
  is charged to the call's own work budget and output-stack limit
  (`ast::Parse::enter`). The kinds it shows are public: `CallingConv`,
  `PrimitiveKind`, `TagKind`, `IntrinsicFunctionKind`, `StorageClass`,
  `PointerAffinity`, `FunctionRefQualifier` and `Qualifiers`, each
  `#[non_exhaustive]`. The output code reads none of it: the rendering
  under every flag is unchanged.

### Bounds

rdex demangles names it does not trust. Each bound is in the crate and is
refused by name:

| bound | default | refusal | measured over the corpus (limits lifted) |
|---|---|---|---|
| parse depth | 128 | `DepthLimit` | deepest 45 |
| output-walk stack, measured from where the walk starts | 256 KiB | `OutputStackLimit` | at most 31,751 bytes in a release build |
| bytes per rendering, checked before each write | 65,536 | `OutputLimit` | longest 15,248 |
| arena bytes | 256 per byte of the name + 64 KiB | `MemoryLimit` | at most 168.7 per byte; every name within 128 n + 10,944 (161.5 and 128 n + 704 before task DEMANGLE-SIG, below) |
| work steps | 128 per byte + 16,384 | `WorkLimit` | at most 48.8 per byte (p99.99 39.9); every name within 64 n |
| AST nodes | 2 per byte + 2,048 | `NodeLimit` | at most 1,376 (0.88 per byte for n >= 16, p99.99 0.71); at most 1.0 per byte seen, also in probes of the `?$` retry path |

The node limit is not proven never to refuse what 2.1.2 allowed; that is
measured. 2.1.2 allowed 2,048 nodes; the limit is 2 n + 2,048, and a name
would have to need more than 2 nodes per byte to be refused by the fork
where 2.1.2 answered. The most seen is 1.0 per byte (review R3).

How the defaults were set: each per-byte slope is twice the smallest slope
that covers every corpus name with no base (arena 128, work 64, nodes 1),
with one exception, the arena, whose fit needs a base of 704 at slope 128.
Task DEMANGLE-SIG gave every named identifier one more word, where its text
came from (`ast::NameOrigin`); over the corpus that moved the arena's most
per byte from 161.5 to 168.7 and the fit's base from 704 to 10,944 bytes
(bumpalo's chunks double, so a name that needs a few bytes more can take a
chunk twice the size). The default, 256 per byte and 64 KiB, still covers
every name, and no corpus name is refused (1,221,711 names through
`demangle_into_measured`, 2026-09-29).
The bases were not fitted: they are generous floors for short names (64 KiB,
16,384 steps, upstream's 2,048 nodes), far above what any short name uses
(the largest name under 16 bytes needs 1,408 arena bytes, 82 steps, 13
nodes). The depth, stack and output limits are constants, at 2.8x, 8x and
4.3x the corpus maximum.

The arena budget covers the arena, not the whole call: the node lists
built outside the arena and the result string are on the heap. The whole
call is bounded by `Limits::whole_call_bound(n)`, the arena budget plus
twice `max_output` plus 16 bytes per node and per name byte: 304 n + 224 KiB
by default. Measured over the corpus, no call held more than 277,872 bytes
or 171.4 per byte, and none passed even the arena budget; over the 25 fuzz
findings, 523,672 at most.

No corpus name is refused by a bound. The output walk is bounded by the stack it
uses rather than by a node count: a count needs a decrement after every node,
which cost 6% of the corpus time, where the stack extent needs one comparison
before it (no `unsafe`: the address of a local, as an integer). A 30 KB pointer chain runs on 384 KiB
of stack in a debug build. The arena limit is bumpalo's allocation limit,
checked before a new chunk is taken; every arena allocation is fallible. A
work step is a parse production, a node created, a node the output walk
visits, and a byte written or compared while remembering a back-reference.
Three super-linear paths were removed rather than bounded: the writer's
`last_char` (it re-validated the whole output per token), the local-scope
pattern test (it scanned to the next `?` in the rest of the name per scope
piece), and rendering a template name to remember when all ten
back-reference slots are full.

### Dependencies

bitflags 2.13.2, bumpalo 3.20.3, smallvec 1.16.2 and thiserror 2 are kept,
each for a reason recorded in its commit. arrayvec and nonmax are replaced by
std (`fixed::FixedList`, `NonZeroUsize`), measured no slower. smallvec 2 is
still in beta.

### `unsafe`

None. Upstream's eleven blocks are each replaced by the checked form,
measured no slower, and the crate is `#![forbid(unsafe_code)]`.

### Tests

- `src/tests.rs`: upstream's 31 tests, one expectation changed (the `G`
  thunk, marked `rdex`).
- `tests/llvm.rs`: LLVM's 25 `ms-*.test`/`invalid-manglings.test` files at
  `llvmorg-23.1.2`, unchanged, under a FileCheck subset (1,504 directives).
- `tests/dbghelp_fixes.rs`, `tests/llvm_flags.rs`: the corrections and the
  ported flags, each red before its change.
- `tests/bounds.rs`, `tests/budgets.rs`, and `tests/hostile/`: the 25 names
  DEMANGLE-EVAL's fuzz run found, as regressions.
- `tests/upstream_equivalence.rs`: the standing equivalence test against the
  pristine release (above).
- `tests/unreached_paths.rs`: the grammar paths no real name reaches and no
  other test ran (an llvm-cov run over the corpus), each pinned by a crafted
  name checked against dbghelp.
- `tests/mutation_survivors.rs`: a test for each mutant that survived on a
  path real names reach and is observable (`mutants.recorded`).
- `tests/compiler_witness.rs`: 36 declarations compiled by cl.exe
  (`tests/witness/declarations.cpp`, regenerated off-line by `cargo xtask
  demangle-witness` into `tests/witness/cl.tsv`); the crate must render each
  as it was declared. Meaning is judged here, not against dbghelp. Ten (task
  DEMANGLE-SIG) are function signatures and an adjustor thunk, whose
  structure rdex's `tests/demangle_structure.rs` also holds; the last five
  (task R28) are static data members whose trailing cv is the pointee's.
- `tests/ast_view.rs` (task DEMANGLE-SIG): the view of a parse, its name
  origins, what it drops, what it left unread (task R28), and a walk held
  to the call's budget.
- `tests/dbghelp_style.rs`: every rule of the default style, with dbghelp's
  text. `src/tests.rs`, `tests/llvm.rs`, `tests/llvm_flags.rs`,
  `tests/dbghelp_fixes.rs`, `tests/unreached_paths.rs`, `tests/budgets.rs`,
  `tests/mutation_survivors.rs` and the equivalence test run in
  `OutputStyle::Llvm`, the spelling their expectations were written in.

Outside the crate, in rdex: the gate's dbghelp leg
(`rdex/tests/demangle_host_oracle.rs`, `RDEX_REQUIRE_DEMANGLE_ORACLE`) holds
`rdex::demangle::msvc` to `UnDecorateSymbolName`'s text exactly over a
digest-pinned 49,992-name sample, every name that is not exact named in
`rdex/tests/demangle_oracle/known.tsv` with who is right and the digest of
rdex's answer; `cargo xtask demangle-eval --corpus
<dir>` runs the whole corpus off-line; the fuzz target `demangle` reaches this
crate through `rdex::demangle::any`, and its findings replay in
`rdex/tests/fuzz_regressions.rs`; `mutants.recorded` is the mutation sweep.

## LLVM since the base

Every commit to `MicrosoftDemangle.cpp`, `MicrosoftDemangleNodes.cpp` and
their headers between `4985f25` and `llvmorg-23.1.2`:

| LLVM commit | what | here |
|---|---|---|
| `ef067cf4b6d4` | auto NTTP for function pointers, data pointers, integers | already in 2.1.2 (`ms-auto-templates.test` passes) |
| `d1dc41698383` | auto NTTP for pointers to members | already in 2.1.2 (same) |
| `3706c12c8e2d` | ArenaAllocator not copyable | no behaviour; C++ only |
| `9ae24fca2522` | comment typos | no behaviour |
| `8280651ad57c` | `auto`/`decltype(auto)` placeholder return types | already in 2.1.2 (`ms-placeholder-return-type.test` passes) |
| `fa0cf3d39e03` | Arm64EC: a new entry point for the mangler to find where `$$h` goes | does not apply: no demangling change, and rdex does not mangle |
| `d4c16424cf29` | stricter wide string literals | ported |
| `a3283a92aea1` | `__ptrauth` | ported |
| `2fcf1f8279b8` | LLVM-style RTTI for the AST | no behaviour; Rust enums already |
| `04f5198e3ecb` | DLL export annotations | no behaviour |
| `3641e269b0fd`, `a1f0fe140a0e` | the whole target chain of a special table | ported |
| `04b05998b167` | unused includes | no behaviour |
| `c0ddc3c5ce0e` | more output flags | ported (two flags; the others existed) |

## Syncing with LLVM

A manual procedure, run when LLVM tags a release; nothing in the gate reaches
the network. `<synced>` is the tag in the Provenance table, `<tag>` the new
one.

1. In a clone of `https://github.com/llvm/llvm-project` with both tags
   fetched, list what moved in the demangler and its tests:

   ```sh
   git log --oneline <synced>..<tag> -- \
     llvm/lib/Demangle/MicrosoftDemangle.cpp \
     llvm/lib/Demangle/MicrosoftDemangleNodes.cpp \
     llvm/include/llvm/Demangle/MicrosoftDemangle.h \
     llvm/include/llvm/Demangle/MicrosoftDemangleNodes.h \
     llvm/test/Demangle/invalid-manglings.test \
     'llvm/test/Demangle/ms-*.test'
   ```

2. Each commit gets a row in "LLVM since the base" above: ported (as its own
   commit here, the LLVM hash in the message, with the LLVM test that came
   with it) or not applying, with the reason.
3. Copy `invalid-manglings.test` and every `ms-*.test` at `<tag>` over
   `tests/llvm/`, unchanged, and run `cargo test -p rdex-undname --test llvm`.
   The test runs in `OutputStyle::Llvm`, LLVM's spelling, so a CHECK line
   compares byte for byte; a port that changes what the output code writes
   must keep the default style's `tests/dbghelp_style.rs` green too.
   A check that fails is either a change still to port or a divergence listed
   in `tests/llvm.rs` with its reason; nothing else.
4. Move the tag in the Provenance table and under "Version", and in the xtask
   test that reads it (`the_hard_fork_keeps_its_provenance_and_its_equivalence_test`
   in `xtask/src/guards/vendor.rs`).
5. Re-measure: `cargo test -p rdex-undname` (the equivalence test names every
   class a port moves), `RDEX_REQUIRE_DEMANGLE_ORACLE=1 cargo test -p rdex
   --test demangle_host_oracle`, and `cargo xtask demangle-eval --corpus <dir>`
   for the dated figures in `docs/demangle-eval-2026-09.md`.

The sync to `llvmorg-23.1.2` was done this way (task DEMANGLE-UNDNAME, A5,
2026-09-28).
