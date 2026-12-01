# External fetch and the extended Mode64 gather matrix

Base: `82ae3afe`. The inputs are self-authored arithmetic instructions and
small test backings. This is not a benchmark, a full gate, or a VectRE run.

## Fetch and exact execute permission

- A successful `on_fetch` callback that requests a stop does so before
  reading the current external window. The trace checks no backing read,
  no retired instruction, preservation of a callback's RIP redirect, and
  a successful explicit resume. The original implementation returned a
  fetch permission error instead of the clean stop. Errors returned by the
  callback itself and fault-hook outcome semantics are unchanged.
- The initial host-supplied Mode16 IP is the source of the first window.
  Continuation and sequential retirement wrap at guest IP width. A tiny
  sparse backing exercises two discontinuities in one benign instruction:
  removal of upper host-IP bits, then width wrap. Exact permission
  metadata follows both actual transitions. All addresses in this
  observation have the same read/execute permissions.
- The logical page distance is limited to the fetch window before narrowing
  to host `usize`. On i686 the original code requested zero bytes at the
  start of a logical 4 GiB page; the sparse test uses no corresponding host
  allocation. The fixed request is 16 bytes.
- A separate external backing observes byte-granular execute refusal
  during fresh, cached, and invalid decoding. It checks the rejected
  byte and unchanged retired count. Unconsumed lookahead is not included
  in the execute permission requirement.

Permanent regressions: `remu64/tests/fetch_geometry_test.rs` and
`remu64/tests/execution_count_test.rs`. Local run receipts are in
`target/verification/fetch-geo-82ae3afe`.

## QQ, floating gather, and individual elements across a page boundary

[Extended evidence](../../../../docs/evidence/avx2-gather-extended-82ae3afe.zip)
contains the native sources, pinned manifest, raw runs, direct Remu64
client, and verifier. Both sides passed the architectural contract for
192 cases covering `VPGATHERQQ`, `VGATHERDPS`, `VGATHERDPD`,
`VGATHERQPS`, and `VGATHERQPD` (VEX.L=1, Mode64). There were 48 active
cross-page cases and 48 paired masked controls. The reported fault address
is the first inaccessible byte, not the start of the element.

The test repairs permissions between runs, changes earlier source data, and
resumes at the saved RIP. It checks the required completed lanes, reported
fault address, masks and final output, without requiring the same optional
order above the faulting lane. It does not extend native evidence to Mode32,
other CPU families or all encodings. No performance claim is made.
