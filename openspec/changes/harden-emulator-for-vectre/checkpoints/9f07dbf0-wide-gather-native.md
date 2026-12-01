# Wide AVX2 gather checked on silicon and Remu64

- [x] Paired `VPGATHERDD`, `VPGATHERDQ` and `VPGATHERQD` VEX.L=1 in
  Mode64 on actual AMD hardware and direct Remu64 `9f07dbf0`.
- [x] 64 cases per side: every live lane, twice active and twice masked.
  Active faults point at the protected boundary and keep RIP on the gather.
  Both YMM snapshots are observed. Required completed lanes retain their old
  result after page repair changes their inputs and restarts the same RIP.
- [x] Archived exact input, raw outputs and verifier:
  [avx2-gather-fault-9f07dbf0.zip](../../../../docs/evidence/avx2-gather-fault-9f07dbf0.zip).
  Extract-and-verify returned `full_contract_pass` on both streams. The
  verifier rejects six injected defects; it does not demand identical
  implementation-defined higher-lane progress.

This closes the scoped mixed-width/YMM restart checkpoint, not all gather:
QQ and floating forms, individual elements crossing a boundary, and hardware
Mode32 are not covered by this receipt. No new runtime change, gate result
or performance claim is implied.
