# P4 facade proposal: the virtual-call query (for VectRE sign-off)

Status: **SIGNED OFF by VectRE on 2026-09-29, with additions.** See "Agreed additions" at the end. They override the sketch below wherever the two differ. It belongs to `2026-09-29-class-recovery.md`, P4. Nothing here ships until VectRE signs off.

## Division of labour (as agreed)
- **VectRE's dataflow supplies:** the call site's receiver static type and the slot it calls.
- **rdex supplies:** the candidate targets, each with a tier and a proof.
- **rdex's own light dataflow:** a fallback, and the oracle on the witness corpus. Where the two disagree, that is a finding.

## Shape

```rust
/// Build once per image (or per module in a dump). Cost is O(classes + vtable slots).
/// A query then costs O(size of its answer).
pub struct VirtualCallIndex { /* private */ }
impl VirtualCallIndex {
    pub fn build(types: &TypeInfo) -> VirtualCallIndex;
    pub fn resolve(&self, q: &VirtualCallQuery) -> VirtualCallAnswer;
}

#[non_exhaustive]
pub struct VirtualCallQuery {
    pub receiver: Receiver,
    pub slot: SlotRef,
    /// The call site's XFG hash, where the image has one; it narrows by prototype.
    pub xfg_hash: Option<u64>,
}

#[non_exhaustive]
pub enum Receiver {
    /// The static type is exactly known.
    Class(ClassKey),
    /// One of these classes (a union from dataflow).
    OneOf(Vec<ClassKey>),
    /// No static type: every vtable with this slot shape is a candidate (Tier::Candidate).
    Unknown,
}

/// Content key, never an address.
#[non_exhaustive]
pub enum ClassKey {
    /// MSVC `.?AV…@@` / Itanium `_ZTS…` decorated name.
    RttiName(String),
    /// From exported or public mangled members via `msvc_structured` (`this_class`, rendered).
    MangledClass(String),
    /// Only within one TypeInfo build.
    Id(ClassId),
}

#[non_exhaustive]
pub enum SlotRef {
    /// A slot index in the class's primary vtable (vfptr at offset 0).
    Primary { index: u32 },
    /// A slot in the vtable reached through the vfptr at `vfptr_offset` in the object:
    /// multiple inheritance, secondary bases.
    AtVfptr { vfptr_offset: u32, index: u32 },
}

#[non_exhaustive]
pub struct VirtualCallAnswer {
    pub candidates: Vec<VirtualTarget>,
    pub completeness: Completeness,
}

#[non_exhaustive]
pub struct VirtualTarget {
    /// Function start VA, after following a thunk; `None` for `_purecall` or an empty slot.
    pub target: Option<u64>,
    pub class: ClassId,
    pub vtable: VTableId,
    /// Function / PureCall / AdjustorThunk{this_delta} / VtordispThunk{..} / Import{..}
    pub kind: SlotKind,
    pub tier: Tier,
    /// Why this candidate is included, from the evidence graph.
    pub proof: Vec<ProofStep>,
}

#[non_exhaustive]
pub enum Completeness {
    /// Every class derived from the receiver is known in this image.
    Closed,
    /// Derived classes may exist that rdex cannot see (other modules, `Unknown` receiver,
    /// a class exported for inheritance). The reason is named.
    Open { reason: OpenReason },
}

#[non_exhaustive]
pub enum Tier { Proven, Inferred, Candidate, Observed /* dump census / emulation */ }
```

## States kept distinct (the reason for each field)
- **The slot is a `_purecall`, an empty slot or an import.** Each is its own `SlotKind`, never a missing candidate.
- **Adjustor and vtordisp thunks.** `target` is the real function, and `kind` carries the `this` delta. Your decompiler needs it.
- **Multiple inheritance.** A call through a secondary vfptr is `AtVfptr`, never a guessed primary index.
- **Identical-code-folded shared vtables.** A candidate can be shared by several classes. It is listed once per class, so that no class is chosen for you.
- **Open world.** `Completeness::Open` means the candidate list is a lower bound. This state must not collapse with `Closed`.
- **Observed tier.** Targets seen in the dump object census, or in emulation, are true for that process run. They are not proven for every run.

## Proof
`ProofStep` is a small `#[non_exhaustive]` enum:
- `RttiHierarchy{ .. }`
- `VtableSlot{ vtable, index }`
- `ThunkFollowed{ from, delta }`
- `XfgMatch{ hash }`
- `CfgValid`
- `ObservedInDump{ count }`
- `ExportName{ .. }`

It is enough for VectRE's "why?" view without re-deriving anything.

## Measurement
`cargo xtask class-eval` scores `resolve` against the witness truth. There are three input modes:
1. rdex's fallback static types;
2. VectRE's `site_types.csv`;
3. the truth's own static type, which gives an upper bound.

Reported per mode: containment, exact-match rate, mean set size, and the share answered `Closed`.

## Questions for VectRE
1. Is `ClassKey::RttiName` (the decorated name) the key you want to persist, or should rdex add a class `key_bytes`, in the same spirit as DEMANGLE-SIG?
2. Do you need the query in batch form (`resolve_all(&[VirtualCallQuery])`), or is one call per site fine?
3. Should `Receiver::Unknown` be allowed at all, given how large its answers are, or refused with a reason?

## Agreed additions (VectRE sign-off, 2026-09-29)
1. **Class key.** Add `ClassKey::key_bytes()` plus `CLASS_KEY_VERSION`, following DEMANGLE-SIG: a magic prefix and a version, with the encoding documented byte by byte and pinned by golden tests.
   - The key is derived from the canonical structured class name: the MSVC name with its template arguments, built through the fork's structure.
   - The same class reached as `RttiName` or as `MangledClass` must give identical bytes. A test checks this on every witness class that has both.
   - `ClassKey::Id` has no `key_bytes`. The type makes this impossible to express, not merely unlikely.
2. **Batch resolution.** `resolve_all_with(&[VirtualCallQuery], &dyn CancelProbe) -> Result<Vec<VirtualCallAnswer>, Cancelled>` uses the R8 cancellation style. Answers come back in query order, and it is added to the `cancel_latency` doors.
3. **Unknown receiver.** `Receiver::Unknown` is allowed, but bounded. The query carries a `limit`. The answer is `Open` with `total` and `truncated`, and every candidate is at most `Tier::Candidate`.
4. **Cross-module index.** `VirtualCallIndex::build_many(&[&TypeInfo])` covers the modules of one process or dump. `Closed` is reachable only when every loaded module is included. `OpenReason` names the modules that were missing.
5. **Observed tier.** `Tier::Observed` carries its evidence: the dump identity (name and digest) with a live-object count, or an emulation run id.
6. **Proof steps.** Each `ProofStep` has a stable `rule_id()` (a `&'static str`, never renamed) and a human-readable sentence (`Display`).
7. **Sharing.** `VirtualCallIndex: Send + Sync`, so it can be shared cheaply through an `Arc`. A compile test pins this, like `vm_memory_send_test`.
8. **Prerequisite.** Fix the vtable-end overrun first: mfc140u slot precision is 99.7% today. The P0 class-eval gate replay pins the fix.
