# External pack and compiler-buffer comparison at 014310f1

The official pack ran both minimal and default profiles on a clean checkout
of exactly `014310f19d182befa79cbd1410eff6c90721951b`, 32 steps each. The pair
validator accepted the real receipts; its controls rejected 134 invalid pairs.
Both profile logs include the check that a refused incomplete installation
keeps previously published frame outputs. Raw receipts: sibling
`014310f1-external-pack.zip`.

The separate [MSVC arithmetic observation](../../../../docs/evidence/msvc-buffer-mix/README.md)
compares two optimization levels on each Windows ABI. All 160 return-and-buffer
projections from each engine matched the independent reference, with a native
process of matching width for each DLL. This does not certify vector registers,
OS behavior, full workspace quality or performance. No VectRE run or change.
