use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

use super::*;
use crate::diagnostics::{
    CENSUS_ANALYSIS_CAPPED, CENSUS_LIFECYCLE_UNDECIDED, CENSUS_STACK_UNBOUNDED,
};
use crate::dump_heap::{
    BlockOrigin, BlockProof, BlockState, Discovery, FrontEnd, Heap, HeapBlock, HeapKind, HeapWidth,
    LayoutFamily,
};

/// A checkpoint with no probe, for the helpers that take one.
fn never() -> crate::cancel::Checkpoint<'static> {
    crate::cancel::Checkpoint::never()
}

fn head(va: u64, class_key: u64, offset: i64, tables: u16) -> VftableHead {
    VftableHead {
        head: va,
        class_key,
        offset,
        cd_offset: 0,
        width: 8,
        class_tables: tables,
        slot0: 0,
    }
}

fn block(address: u64, user_size: u64, state: BlockState) -> HeapBlock {
    HeapBlock {
        address,
        user_address: Some(address),
        user_size: Some(user_size),
        block_size: user_size,
        state,
        origin: BlockOrigin::Backend { segment: 0 },
        proof: BlockProof::HeaderChecksum,
    }
}

fn heaps(blocks: Vec<HeapBlock>) -> DumpHeaps {
    DumpHeaps::from_parts(
        vec![Heap {
            base: 0x1000,
            width: HeapWidth::Bits64,
            kind: HeapKind::Nt,
            front_end: FrontEnd::None,
            discovery: Discovery::HeapList,
            layout: Some(LayoutFamily::Nt26100),
            segments: Vec::new(),
            blocks,
            gaps: Vec::new(),
            refusals: Vec::new(),
            crt_debug_blocks: Vec::new(),
        }],
        Vec::new(),
    )
}

/// `lea rax, [rip+to]` at `at`.
fn lea_rax(at: u64, to: u64) -> [u8; 7] {
    let d = (to.wrapping_sub(at + 7) as u32).to_le_bytes();
    [0x48, 0x8d, 0x05, d[0], d[1], d[2], d[3]]
}

/// `bytes` at `at`, in a memory mapped a page around them.
fn code_at(at: u64, bytes: &[u8]) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    let page = at & !0xfff;
    let end = (at + bytes.len() as u64 + 0xfff) & !0xfff;
    memory
        .map(page, (end - page) as usize, Permission::ALL)
        .unwrap();
    memory.write(at, bytes).unwrap();
    memory
}

fn run(
    regions: &[(u64, &[u8])],
    heaps: &DumpHeaps,
    prepared: &Prepared,
    threads: &[ThreadRoots],
    code: &dyn MemoryTrait,
) -> Census {
    census(&CensusInput::new(regions, heaps, prepared, threads, code))
}

/// [`run`] with one quiet thread added, whose completeness certificate holds
/// (task K2 fix round G5): its context read, its one-word stack captured,
/// its instruction pointer in an executable section that stores nothing. A
/// census with no thread asserts no `Live`, and with it no exact class.
fn run_certified(
    regions: &[(u64, &[u8])],
    heaps: &DumpHeaps,
    prepared: &Prepared,
    code: &dyn MemoryTrait,
) -> Census {
    const QUIET_CODE: u64 = 0x7f00_0000;
    const QUIET_STACK: u64 = 0x7e00_0000;
    let width = prepared.heads.first().map_or(8, |h| h.width);
    let mut prepared = prepared.clone();
    prepared
        .spans
        .push(ImageSpan::new(QUIET_CODE, QUIET_CODE + 0x1000, true, false));
    let word = vec![0u8; usize::from(width)];
    let mut all: Vec<(u64, &[u8])> = regions.to_vec();
    all.push((QUIET_STACK, word.as_slice()));
    let thread = [
        ThreadRoots::new(99, width, (QUIET_STACK, QUIET_STACK + u64::from(width)))
            .with_context(QUIET_STACK, vec![0; 16])
            .with_ip(QUIET_CODE + 0x10),
    ];
    run(&all, heaps, &prepared, &thread, code)
}

/// The census's refusals but the certificate's own `PE0197` (a fixture
/// with no thread, or with threads whose instruction pointer it does not
/// give, has an incomplete certificate by construction).
fn refusals_but_certificate(census: &Census) -> Vec<&Refusal> {
    census
        .refusals
        .iter()
        .filter(|r| !r.subject.ends_with("lifecycle certificate"))
        .collect()
}

fn state_at(census: &Census, start: u64) -> Option<&'static str> {
    census
        .objects
        .iter()
        .find(|o| o.start == start)
        .map(|o| o.state.name())
}

/// The lifecycle state of the object at `start` (task K2 fix round G5): its
/// own verdict, apart from the identity [`state_at`] names.
fn life_at(census: &Census, start: u64) -> Option<&'static str> {
    census
        .objects
        .iter()
        .find(|o| o.start == start)
        .and_then(|o| o.lifecycle.as_ref())
        .map(|l| l.state.name())
}

/// The object's lifecycle state's name, `-` for none.
fn life_name(o: &ReportedObject) -> &'static str {
    o.lifecycle.as_ref().map_or("-", |l| l.state.name())
}

/// Whether the object's lifecycle is unknown (not assessed).
fn is_unknown(o: &ReportedObject) -> bool {
    o.lifecycle
        .as_ref()
        .is_some_and(|l| l.state == LifecycleState::Unknown)
}

#[test]
fn a_free_block_is_stale_and_a_zero_copy_is_not_live() {
    let circle = 0x10_0000u64;
    let global = 0x20_0000u64;
    let live = 0x30_0000u64;
    let decoy = 0x30_1000u64;
    let freed = 0x30_2000u64;
    let mut image = vec![0u8; 0x40];
    image[0..8].copy_from_slice(&circle.to_le_bytes());
    image[8] = 0x5a;
    let mut live_bytes = vec![0u8; 0x20];
    live_bytes[0..8].copy_from_slice(&circle.to_le_bytes());
    live_bytes[8] = 0x5a;
    let mut decoy_bytes = vec![0u8; 0x20];
    decoy_bytes[0..8].copy_from_slice(&circle.to_le_bytes());
    let mut freed_bytes = vec![0u8; 0x20];
    freed_bytes[0..8].copy_from_slice(&circle.to_le_bytes());
    freed_bytes[8] = 0x5a;
    let regions = [
        (global, image.as_slice()),
        (live, live_bytes.as_slice()),
        (decoy, decoy_bytes.as_slice()),
        (freed, freed_bytes.as_slice()),
    ];
    let prepared = Prepared {
        heads: vec![head(circle, circle, 0, 1)],
        spans: vec![ImageSpan {
            start: global,
            end: global + 0x1000,
            executable: false,
            writable: true,
        }],
        ..Prepared::default()
    };
    let walked = heaps(vec![
        block(live, 0x20, BlockState::Busy),
        block(decoy, 0x20, BlockState::Busy),
        block(freed, 0x20, BlockState::Free),
    ]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    let at = |a: u64| census.objects.iter().find(|o| o.start == a);
    assert_eq!(
        at(global).map(|o| (o.state.name(), o.location.name())),
        Some(("live", "global"))
    );
    assert_eq!(state_at(&census, live), Some("live"));
    assert!(
        at(decoy).is_none(),
        "a zeroed copy of a vptr is not an object"
    );
    assert_eq!(state_at(&census, freed), Some("stale"));
    // What the decoy rule withheld is counted and named (`PE0196`).
    let said: Vec<_> = census
        .refusals
        .iter()
        .filter(|r| r.code == crate::diagnostics::CENSUS_OBJECT_SUPPRESSED)
        .collect();
    assert_eq!(said.len(), 1, "{:?}", census.refusals);
    assert_eq!(said[0].subject, "decoy objects");
    assert!(
        said[0]
            .message
            .starts_with("1 vptr word(s) are not reported"),
        "{}",
        said[0].message
    );
    assert!(
        said[0].message.contains(&format!("64-bit {decoy:#x}")),
        "{}",
        said[0].message
    );

    // An uncaptured tail is not a zero tail: the same copy with its tail
    // outside the dump is reported, not withheld (task K2 stage GREEN
    // part 2).
    let short_regions = [
        (global, image.as_slice()),
        (live, live_bytes.as_slice()),
        (decoy, &decoy_bytes[..8]),
        (freed, freed_bytes.as_slice()),
    ];
    let census = run(&short_regions, &walked, &prepared, &[], &OwnedMemory::new());
    assert_eq!(
        state_at(&census, decoy),
        Some("live"),
        "a tail the dump does not hold suppresses nothing"
    );
    assert!(
        !census
            .refusals
            .iter()
            .any(|r| r.code == crate::diagnostics::CENSUS_OBJECT_SUPPRESSED),
        "{:?}",
        census.refusals
    );
}

#[test]
fn two_vfptrs_are_one_object_and_a_member_is_embedded() {
    let primary = 0x10_0000u64;
    let second = 0x10_0010u64;
    let member = 0x10_0100u64;
    let obj = 0x40_0000u64;
    let mut bytes = vec![0u8; 0x40];
    bytes[0..8].copy_from_slice(&primary.to_le_bytes());
    bytes[0x10..0x18].copy_from_slice(&second.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&member.to_le_bytes());
    bytes[0x28] = 1;
    let regions = [(obj, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![
        head(primary, primary, 0, 2),
        head(second, primary, 0x10, 2),
        head(member, member, 0, 1),
    ]);
    let walked = heaps(vec![block(obj, 0x40, BlockState::Busy)]);
    let census = run_certified(&regions, &walked, &prepared, &OwnedMemory::new());
    assert_eq!(census.objects.len(), 2, "{:?}", census.objects);
    let owner = census.objects.iter().find(|o| o.start == obj).unwrap();
    assert_eq!(owner.state.name(), "live");
    assert_eq!(owner.tier.name(), "proven");
    assert_eq!(owner.exactness.name(), "exact");
    assert_eq!(owner.class_vftable, primary);
    let inner = census
        .objects
        .iter()
        .find(|o| o.start == obj + 0x20)
        .unwrap();
    assert_eq!(inner.state.name(), "embedded");
    assert_eq!(inner.location.name(), "embedded");
}

/// Ruling R3: the cookie's count gives the element size; a pool slot is
/// stale when a free list walked from the header goes through it and ends
/// in null.
#[test]
fn an_array_cookie_marks_elements_and_a_pool_free_list_marks_stale() {
    let vt = 0x10_0000u64;
    // A class whose second vftable sits at 8: its object in a free slot
    // keeps that vptr while the slot's first word is the list's link.
    let (two, two_b) = (0x10_0100u64, 0x10_0110u64);
    let arr = 0x50_0000u64;
    let mut bytes = vec![0u8; 0x28];
    bytes[0..8].copy_from_slice(&2u64.to_le_bytes());
    bytes[8..16].copy_from_slice(&vt.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&vt.to_le_bytes());
    let pool = 0x60_0000u64;
    let mut pool_bytes = vec![0u8; 0x80];
    let slot0 = pool + 0x20;
    let slot1 = pool + 0x40;
    let slot2 = pool + 0x60;
    // Header: the free list's head is slot1; slot1 links to slot2, which
    // ends it.
    pool_bytes[8..16].copy_from_slice(&slot1.to_le_bytes());
    pool_bytes[0x20..0x28].copy_from_slice(&vt.to_le_bytes());
    pool_bytes[0x28] = 1;
    pool_bytes[0x40..0x48].copy_from_slice(&slot2.to_le_bytes());
    pool_bytes[0x48..0x50].copy_from_slice(&two_b.to_le_bytes());
    let regions = [(arr, bytes.as_slice()), (pool, pool_bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![
        head(vt, vt, 0, 1),
        head(two, two, 0, 2),
        head(two_b, two, 8, 2),
    ]);
    let walked = heaps(vec![
        block(arr, 0x28, BlockState::Busy),
        block(pool, 0x80, BlockState::Busy),
    ]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    let elements: Vec<_> = census
        .objects
        .iter()
        .filter(|o| o.location.name() == "array")
        .collect();
    assert_eq!(elements.len(), 2, "{:?}", census.objects);
    assert!(elements.iter().all(|o| o.state.name() == "array_element"));
    let stale = census.objects.iter().find(|o| o.start == slot1).unwrap();
    assert_eq!(stale.state.name(), "stale");
    assert_eq!(stale.location.name(), "pool");
    assert_eq!(stale.exactness.name(), "at_least");
    assert_eq!(state_at(&census, slot0), Some("live"));
}

/// A class's constructor and destructor, both storing its vftable, each
/// with a call whose return address a parked thread's stack holds.
struct LifecycleFixture {
    vt: u64,
    ctor_ret: u64,
    dtor_ret: u64,
    /// A code word inside the constructor that no call precedes.
    ctor_not_ret: u64,
    prepared: Prepared,
    code: OwnedMemory,
}

fn lifecycle() -> LifecycleFixture {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    let ctor = text;
    let dtor = text + 0x100;
    // ctor: lea rax,[rip+vt]; mov [rcx],rax (the store through `this`);
    // mov rbx,rcx (`this` kept in a callee-saved register); call rel32 at
    // +0x10; nop..; dtor alike.
    let mut bytes = vec![0x90u8; 0x200];
    for f in [0usize, 0x100] {
        bytes[f..f + 7].copy_from_slice(&lea_rax(text + f as u64, vt));
        bytes[f + 7..f + 10].copy_from_slice(&[0x48, 0x89, 0x01]);
        bytes[f + 10..f + 13].copy_from_slice(&[0x48, 0x89, 0xcb]);
        bytes[f + 0x10] = 0xe8;
        bytes[f + 0x11..f + 0x15].copy_from_slice(&0u32.to_le_bytes());
    }
    let code = code_at(text, &bytes);
    let prepared = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        stores: vec![
            VptrStore { at: ctor, head: vt },
            VptrStore { at: dtor, head: vt },
        ],
        spans: vec![ImageSpan {
            start: text,
            end: text + 0x200,
            executable: true,
            writable: false,
        }],
        functions: vec![
            FunctionSpan::new(ctor, Some(ctor + 0x100)),
            FunctionSpan::new(dtor, Some(dtor + 0x100)),
        ],
        destructors: vec![dtor],
        destructor_classes: BTreeMap::from([(dtor, vec![vt])]),
        chain_heads: BTreeMap::from([(vt, vec![vt])]),
        seeded_classes: vec![vt],
        ..Prepared::default()
    };
    LifecycleFixture {
        vt,
        ctor_ret: ctor + 0x15,
        dtor_ret: dtor + 0x15,
        ctor_not_ret: ctor + 0x30,
        prepared,
        code,
    }
}

fn object(vt: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x20];
    bytes[0..8].copy_from_slice(&vt.to_le_bytes());
    bytes[8] = 1;
    bytes
}

fn stack(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// The witness's case: two objects of one class, one parked in its
/// constructor on one thread and one in its destructor on another. Each
/// thread's own frames decide its own object; another thread's return
/// address does not.
#[test]
fn each_thread_decides_construction_or_destruction_of_the_object_it_holds() {
    let l = lifecycle();
    let (a, b) = (0x40_0000u64, 0x40_1000u64);
    let (oa, ob) = (object(l.vt), object(l.vt));
    let (sa, sb) = (0x30_0000u64, 0x31_0000u64);
    let stack_a = stack(&[l.ctor_ret, a]);
    let stack_b = stack(&[l.dtor_ret, b]);
    let regions = [
        (a, oa.as_slice()),
        (b, ob.as_slice()),
        (sa, stack_a.as_slice()),
        (sb, stack_b.as_slice()),
    ];
    let walked = heaps(vec![
        block(a, 0x20, BlockState::Busy),
        block(b, 0x20, BlockState::Busy),
    ]);
    let threads = [
        ThreadRoots::new(1, 8, (sa, sa + 0x10)).with_context(sa, vec![]),
        ThreadRoots::new(2, 8, (sb, sb + 0x10)).with_context(sb, vec![]),
    ];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(life_at(&census, a), Some("in_construction"));
    assert_eq!(life_at(&census, b), Some("in_destruction"));
    assert!(
        refusals_but_certificate(&census).is_empty(),
        "{:?}",
        census.refusals
    );
}

/// Words below the stack pointer are frames that have returned: a return
/// address and an object pointer there decide nothing, and an object there
/// is not reported.
#[test]
fn a_frame_below_the_stack_pointer_has_returned() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    // [s] ctor return, [s+8] the pointer, [s+0x10] a dead stack object's
    // vptr; the live part starts at s+0x20.
    let mut words = vec![l.ctor_ret, a, l.vt, 1];
    words.extend([0u64; 4]);
    let bytes = stack(&words);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x40)).with_context(s + 0x20, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(state_at(&census, a), Some("live"));
    assert_eq!(
        state_at(&census, s + 0x10),
        None,
        "an object in a returned frame is not reported"
    );
    // The same words above the stack pointer decide.
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x40)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(life_at(&census, a), Some("in_construction"));
    let on_stack = census.objects.iter().find(|o| o.start == s + 0x10);
    assert_eq!(on_stack.map(|o| o.location.name()), Some("stack"));
}

/// A code pointer that no call precedes is not a return address.
#[test]
fn a_code_word_after_no_call_is_not_a_frame() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.ctor_not_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(state_at(&census, a), Some("live"));
}

/// A world whose stack pointer the dump does not hold is read whole, said
/// to be, and decides no construction or destruction.
#[test]
fn a_stack_with_no_stack_pointer_judges_nothing_and_says_so() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(7, 8, (s, s + 0x10))];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live");
    // A leaf class: its vptr names it whatever the thread is doing (G5).
    assert_eq!(o.exactness.name(), "exact");
    assert!(is_unknown(o), "{o:?}");
    assert!(
        !o.proofs.iter().any(|p| p.name() == "object.reach.stack"),
        "{o:?}"
    );
    // The stack's `PE0191`, then the `PE0197` naming the thread whose
    // object it left unknown (task K2 fix round G3).
    assert_eq!(census.refusals.len(), 2, "{:?}", census.refusals);
    assert_eq!(census.refusals[0].code, CENSUS_STACK_UNBOUNDED);
    assert!(census.refusals[0].subject.contains("thread 7"));
    assert_eq!(census.refusals[1].code, CENSUS_LIFECYCLE_UNDECIDED);
    assert_eq!(census.refusals[1].subject, "thread 7 64-bit lifecycle");
}

/// A world whose context the reader refused says why in its `PE0191`
/// message, led by the reader's code; a stack pointer outside the stack says
/// that instead; neither bounds the stack.
#[test]
fn an_unbounded_stack_says_why_it_has_no_stack_pointer() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    // The typed refusal the census keeps; its sentence leads with its code.
    let refused_teb64 = crate::wow64_context::Wow64ContextRefusal::Teb64NotProven {
        thread_id: 7,
        refusal: crate::teb_worlds::TebRefusal::NotCaptured {
            thread_id: 7,
            teb: 0x37_4000,
        },
    };
    let why = refused_teb64.to_string();
    let cases = [
        (
            ThreadRoots::new(7, 8, (s, s + 0x10)).without_context(refused_teb64.clone()),
            why.clone(),
        ),
        (
            ThreadRoots::new(7, 8, (s, s + 0x10)).with_context(s + 0x20, vec![a]),
            format!(
                "the stack pointer {:#x} is outside the stack [{s:#x}, {:#x})",
                s + 0x20,
                s + 0x10
            ),
        ),
        (
            ThreadRoots::new(7, 8, (s, s + 0x10)),
            "the dump holds no stack pointer for this world".to_string(),
        ),
    ];
    for (roots, lead) in cases {
        let census = run(&regions, &walked, &l.prepared, &[roots], &l.code);
        let o = census.objects.iter().find(|o| o.start == a).unwrap();
        assert!(is_unknown(o), "{o:?}");
        assert_eq!(census.refusals.len(), 2, "{:?}", census.refusals);
        assert_eq!(census.refusals[1].subject, "thread 7 64-bit lifecycle");
        let r = &census.refusals[0];
        assert_eq!(r.code, CENSUS_STACK_UNBOUNDED);
        assert_eq!(r.subject, "thread 7 64-bit stack");
        assert!(
            r.message
                .starts_with(&format!("{lead}; so the whole stack is read")),
            "{}",
            r.message
        );
    }
}

/// A refusal then a context leaves no stale reason behind, and the stack is
/// bounded.
#[test]
fn a_context_given_after_a_refusal_bounds_the_stack() {
    let s = 0x30_0000u64;
    let roots = ThreadRoots::new(7, 8, (s, s + 0x10))
        .without_context(crate::wow64_context::Wow64ContextRefusal::SlotZero {
            thread_id: 7,
            teb64: 0x37_4000,
        })
        .with_context(s, vec![1]);
    assert_eq!(roots.no_context, None);
    assert_eq!(roots.sp, Some(s));
    assert_eq!(roots.registers, vec![1]);
}

/// Two threads that hold one object and disagree are not a verdict.
#[test]
fn threads_that_disagree_leave_the_object_unknown() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let (sa, sb) = (0x30_0000u64, 0x31_0000u64);
    let stack_a = stack(&[l.ctor_ret, a]);
    let stack_b = stack(&[l.dtor_ret, a]);
    let regions = [
        (a, oa.as_slice()),
        (sa, stack_a.as_slice()),
        (sb, stack_b.as_slice()),
    ];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [
        ThreadRoots::new(1, 8, (sa, sa + 0x10)).with_context(sa, vec![]),
        ThreadRoots::new(2, 8, (sb, sb + 0x10)).with_context(sb, vec![]),
    ];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live");
    assert!(is_unknown(o), "{o:?}");
    // Each thread that held it is named: its verdict was not the census's.
    let named: Vec<&str> = census
        .refusals
        .iter()
        .filter(|r| r.code == CENSUS_LIFECYCLE_UNDECIDED)
        .map(|r| r.subject.as_str())
        .collect();
    assert_eq!(
        named,
        vec!["thread 1 64-bit lifecycle", "thread 2 64-bit lifecycle"]
    );
}

/// Fix round G3: a thread whose frame decides is named in a `PE0197` when
/// another thread's frame cannot decide and so overrules it.
#[test]
fn a_thread_overruled_by_an_undecided_one_is_named() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let (sa, sb) = (0x30_0000u64, 0x31_0000u64);
    let stack_a = stack(&[l.dtor_ret, a]);
    let regions = [
        (a, oa.as_slice()),
        (sa, stack_a.as_slice()),
        (sb, stack_a.as_slice()),
    ];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let mut regs = vec![0u64; 16];
    regs[6] = a;
    let threads = [
        ThreadRoots::new(1, 8, (sa, sa + 0x10)).with_context(sa, vec![]),
        // Thread 2 holds it in rsi only, which no flow proves is `this`.
        ThreadRoots::new(2, 8, (sb, sb + 0x10)).with_context(sb, regs),
    ];
    let stack_b = stack(&[l.dtor_ret, 0]);
    let regions = [regions[0], regions[1], (sb, stack_b.as_slice())];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert!(is_unknown(o), "{o:?}");
    let named: Vec<&str> = census
        .refusals
        .iter()
        .filter(|r| r.code == CENSUS_LIFECYCLE_UNDECIDED)
        .map(|r| r.subject.as_str())
        .collect();
    assert!(named.contains(&"thread 1 64-bit lifecycle"), "{named:?}");
}

/// A register never decides a frame's verdict (task K2 fix round G4, M-1):
/// a nonvolatile register's value at the dump is the innermost running
/// function's, and the census does not unwind the frames below to prove the
/// deciding frame saved it unchanged. A callee-saved register holding the
/// object leaves it unknown, named in a `PE0197`; a volatile one is not a
/// holder at all.
#[test]
fn a_register_holds_the_object_for_its_thread() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.dtor_ret, 0]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let in_register = |index: usize| -> Vec<u64> {
        let mut r = vec![0u64; 16];
        r[index] = a;
        r
    };
    // rbx (index 3), though the frame's own flow put `this` there.
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, in_register(3))];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live", "{o:?}");
    assert!(is_unknown(o), "{o:?}");
    assert!(
        o.proofs.iter().any(|p| p.name() == "object.reach.register"),
        "{o:?}"
    );
    let r = census
        .refusals
        .iter()
        .find(|r| r.code == crate::diagnostics::CENSUS_LIFECYCLE_UNDECIDED)
        .unwrap();
    assert_eq!(r.subject, "thread 1 64-bit lifecycle");
    assert!(
        r.message.contains("only a callee-saved register holds it"),
        "{}",
        r.message
    );
    // rcx (index 1): volatile, the running function's: no verdict.
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, in_register(1))];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(state_at(&census, a), Some("live"));
    assert!(
        refusals_but_certificate(&census).is_empty(),
        "{:?}",
        census.refusals
    );
}

/// The proofs are declared in the order their names sort, so the derived
/// `Ord` — which `census_under` sorts the proofs by — writes the corpus
/// format's `proofs` field in exactly the order the `&'static str`s did
/// before the enum existed (task K2 stage GREEN part 2).
#[test]
fn the_proofs_sort_as_their_names_do() {
    let declared: Vec<&str> = ObjectProof::ALL.iter().map(|p| p.name()).collect();
    let mut sorted = declared.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted, declared,
        "declare them in the order their names sort"
    );
    let distinct: BTreeSet<&str> = declared.iter().copied().collect();
    assert_eq!(distinct.len(), declared.len(), "two proofs share a name");
    let mut reversed = ObjectProof::ALL;
    reversed.reverse();
    reversed.sort_unstable();
    assert_eq!(reversed, ObjectProof::ALL);
}

/// Every typed word projects into the corpus format as the string it replaced:
/// `write_facts` is the projection, and the comparator and the committed facts
/// read the same bytes as before.
#[test]
fn the_typed_words_project_into_the_corpus_format_unchanged() {
    let census = Census {
        status: CensusStatus::RefusedCap,
        candidates: 3,
        unverified: 1,
        objects: vec![ReportedObject {
            width: 4,
            start: 0x1234,
            state: ObjectState::Embedded,
            tier: ObjectTier::Observed,
            location: ObjectLocation::Pool,
            class_vftable: 0xabc,
            exactness: ClassExactness::AtLeast,
            proofs: vec![ObjectProof::Pool, ObjectProof::ReachStack],
            lifecycle: Some(Lifecycle {
                state: LifecycleState::InDestruction,
                basis: LifecycleBasis::Incomplete(vec![
                    LifecycleReason::IpNotRead,
                    LifecycleReason::NoSeed,
                ]),
            }),
            end: 0x1238,
            extent: ObjectExtent::Vptrs,
        }],
        words: vec![(8, 0x20, 0x30)],
        refusals: Vec::new(),
        undecided: Vec::new(),
        type_descriptors: Vec::new(),
        seed_steps: 0,
        types_open: vec![TypesReason::ModulesCut, TypesReason::CodeUnread],
        stack_bases: BTreeMap::from([("stack_base_single_source".to_string(), 3)]),
        index: ObjectIndex::default(),
    };
    let mut out = String::new();
    write_facts(&mut out, &census);
    assert_eq!(
        out,
        "census\trefused:cap\t3\t1\ncobject\t32\t1234\tembedded\tobserved\tpool\tabc\tat_least\tobject.pool,object.reach.stack\tin_destruction:incomplete=ip_not_read+no_seed\nvword\t64\t20\t30\nctypes\topen\tmodules_cut+code_unread\ncstackbase\tstack_base_single_source\t3\n"
    );
    // Every word of every enum is the word the comparator parses.
    assert_eq!(
        (
            ObjectState::Live.name(),
            ObjectState::Stale.name(),
            ObjectState::Embedded.name(),
            ObjectState::ArrayElement.name(),
            LifecycleState::Live.name(),
            LifecycleState::InConstruction.name(),
            LifecycleState::Unknown.name()
        ),
        (
            "live",
            "stale",
            "embedded",
            "array_element",
            "live",
            "in_construction",
            "unknown"
        )
    );
    assert_eq!(
        (
            ObjectTier::Proven.name(),
            ObjectTier::Candidate.name(),
            ObjectLocation::Heap.name(),
            ObjectLocation::Global.name(),
            ObjectLocation::Array.name(),
            ClassExactness::Exact.name(),
            CensusStatus::Ok.name()
        ),
        (
            "proven",
            "candidate",
            "heap",
            "global",
            "array",
            "exact",
            "ok"
        )
    );
    // And each one prints as its name.
    assert_eq!(ObjectTier::Observed.to_string(), "observed");
    assert_eq!(ObjectProof::HeapFree.to_string(), "object.heap.free");
}

#[test]
fn write_facts_names_each_refusal_by_its_code() {
    let census = Census {
        status: CensusStatus::Ok,
        candidates: 0,
        unverified: 0,
        objects: Vec::new(),
        words: Vec::new(),
        refusals: vec![refused(
            CENSUS_STACK_UNBOUNDED,
            "thread 7 32-bit stack",
            "x",
        )],
        undecided: Vec::new(),
        type_descriptors: Vec::new(),
        seed_steps: 0,
        types_open: Vec::new(),
        stack_bases: BTreeMap::new(),
        index: ObjectIndex::default(),
    };
    let mut out = String::new();
    write_facts(&mut out, &census);
    assert_eq!(
        out,
        "census\tok\t0\t0\ncrefusal\tPE0191\tthread 7 32-bit stack\nctypes\tclosed\t-\n"
    );
}

/// A hostile dump's range or stack at the top of the address space is read
/// up to where its words still fit, and nothing overflows.
#[test]
fn ranges_and_stacks_at_the_top_of_the_address_space_do_not_overflow() {
    let top = 0xFFFF_FFFF_FFFF_F001u64;
    let bytes = vec![0xffu8; 0xfff];
    let regions = [(top, bytes.as_slice())];
    let mut prepared = Prepared::from_heads(vec![
        head(u64::MAX - 7, u64::MAX - 7, 0, 1),
        VftableHead::primary(0xffff_fff0, 4),
    ]);
    prepared.spans = vec![ImageSpan {
        start: u64::MAX - 0x100,
        end: u64::MAX,
        executable: false,
        writable: true,
    }];
    let threads = [
        ThreadRoots::new(1, 8, (top, u64::MAX)).with_context(u64::MAX - 3, vec![u64::MAX]),
        ThreadRoots::new(2, 4, (top, u64::MAX)),
    ];
    let census = run(
        &regions,
        &DumpHeaps::default(),
        &prepared,
        &threads,
        &OwnedMemory::new(),
    );
    assert_eq!(census.status.name(), "ok");
}

/// An x86-shaped map (starts alone) that missed the constructor's start:
/// the nearest start below the constructor's return address is a
/// destructor that ends with `ret` before the constructor begins.
struct MissedStart {
    vt: u64,
    /// The constructor's return address (after its call to the parked
    /// function).
    ctor_ret: u64,
    /// The return address in the caller, after `call ctor`.
    caller_ret: u64,
    prepared: Prepared,
    code: OwnedMemory,
}

fn missed_start() -> MissedStart {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    let dtor = text;
    let ctor = text + 0x10;
    let caller = text + 0x40;
    let parked = text + 0x80;
    let mut b = vec![0xccu8; 0x100];
    let rel = |from_end: u64, to: u64| (to.wrapping_sub(from_end) as u32).to_le_bytes();
    // dtor: mov dword [ecx], vt; ret
    b[0..2].copy_from_slice(&[0xc7, 0x01]);
    b[2..6].copy_from_slice(&(vt as u32).to_le_bytes());
    b[6] = 0xc3;
    // ctor: mov dword [ecx], vt; call parked; ret
    let o = (ctor - text) as usize;
    b[o..o + 2].copy_from_slice(&[0xc7, 0x01]);
    b[o + 2..o + 6].copy_from_slice(&(vt as u32).to_le_bytes());
    b[o + 6] = 0xe8;
    b[o + 7..o + 11].copy_from_slice(&rel(ctor + 11, parked));
    b[o + 11] = 0xc3;
    // caller: call ctor; ret
    let o = (caller - text) as usize;
    b[o] = 0xe8;
    b[o + 1..o + 5].copy_from_slice(&rel(caller + 5, ctor));
    b[o + 5] = 0xc3;
    b[(parked - text) as usize] = 0xc3;
    let code = code_at(text, &b);
    let prepared = Prepared {
        heads: vec![VftableHead::primary(vt, 4)],
        stores: vec![
            VptrStore { at: dtor, head: vt },
            VptrStore { at: ctor, head: vt },
        ],
        spans: vec![ImageSpan {
            start: text,
            end: text + 0x100,
            executable: true,
            writable: false,
        }],
        // The constructor's start is not in the map.
        functions: vec![
            FunctionSpan::new(dtor, None),
            FunctionSpan::new(caller, None),
            FunctionSpan::new(parked, None),
        ],
        destructors: vec![dtor],
        destructor_classes: BTreeMap::from([(dtor, vec![vt])]),
        chain_heads: BTreeMap::from([(vt, vec![vt])]),
        seeded_classes: vec![vt],
        ..Prepared::default()
    };
    MissedStart {
        vt,
        ctor_ret: ctor + 11,
        caller_ret: caller + 5,
        prepared,
        code,
    }
}

fn stack32(words: &[u64]) -> Vec<u8> {
    words
        .iter()
        .flat_map(|&w| (w as u32).to_le_bytes())
        .collect()
}

/// The nearest start below a return address is not its function when the
/// map holds starts alone: the destructor before the constructor does not
/// reach the constructor's call. The caller's `call ctor` names the
/// constructor, whose flow does, and the object is under construction.
#[test]
fn a_start_alone_map_does_not_put_a_constructor_in_the_destructor_before_it() {
    let m = missed_start();
    let a = 0x40_0000u64;
    let oa = object(m.vt);
    let s = 0x30_0000u64;
    let bytes = stack32(&[m.ctor_ret, a, m.caller_ret]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 4, (s, s + 0xc)).with_context(s, vec![])];
    assert_eq!(
        m.prepared.function_of(m.ctor_ret),
        Some(0x20_0000),
        "the nearest start is the destructor"
    );
    let census = run(&regions, &walked, &m.prepared, &threads, &m.code);
    assert_eq!(life_at(&census, a), Some("in_construction"));
}

/// With nothing on the stack naming the constructor, the return address is
/// in a function that stores the vptr and cannot be named: unknown, never
/// the destructor the nearest start would say.
#[test]
fn an_unnamed_function_that_stores_the_vptr_leaves_the_lifecycle_unknown() {
    let m = missed_start();
    let a = 0x40_0000u64;
    let oa = object(m.vt);
    let s = 0x30_0000u64;
    let bytes = stack32(&[m.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 4, (s, s + 8)).with_context(s, vec![])];
    let census = run(&regions, &walked, &m.prepared, &threads, &m.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live");
    assert!(is_unknown(o), "{o:?}");
}

/// Ruling R1: an object in the deciding function's own frame was built
/// there in place, and that function cannot say whether it is under
/// construction: unknown (it used to stay live). An object in an outer
/// frame, held from inside the deciding frame, is judged.
#[test]
fn a_function_does_not_judge_an_object_in_its_own_frame() {
    let l = lifecycle();
    let s = 0x30_0000u64;
    // [s] ctor return; [s+8] the object (vptr, tail); [s+0x18] a pointer
    // to it.
    let own = stack(&[l.ctor_ret, l.vt, 1, s + 8]);
    let regions = [(s, own.as_slice())];
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x20)).with_context(s, vec![])];
    let census = run(&regions, &heaps(vec![]), &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == s + 8).unwrap();
    assert_eq!(
        (o.state.name(), o.location.name()),
        ("live", "stack"),
        "{o:?}"
    );
    assert!(is_unknown(o), "{o:?}");
    // [s] ctor return, [s+8] a pointer to the object; [s+0x10] another
    // return address: the frame boundary; then the caller's home space;
    // [s+0x40] the object, in the outer frame.
    let mut words = vec![l.ctor_ret, s + 0x40, l.dtor_ret, 0, 0, 0, 0, 0];
    words.extend([l.vt, 1]);
    let outer = stack(&words);
    let regions = [(s, outer.as_slice())];
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x50)).with_context(s, vec![])];
    let census = run(&regions, &heaps(vec![]), &l.prepared, &threads, &l.code);
    assert_eq!(life_at(&census, s + 0x40), Some("in_construction"));
}

/// Ruling R1 (a), review finding 1: a frame decides only for an object a
/// register or its own (or an inner) frame points to. Of two objects of
/// one class, the one the inner constructor's frame holds is under
/// construction; the one only an outer frame holds is not judged by the
/// inner frame, but by the outer frame that holds it.
#[test]
fn a_holder_in_an_outer_frame_does_not_decide() {
    let l = lifecycle();
    let (done, building) = (0x40_0000u64, 0x40_1000u64);
    let (od, ob) = (object(l.vt), object(l.vt));
    let s = 0x30_0000u64;
    // [s] ctor return; [s+8] the object it builds; [s+0x10] the caller's
    // return (the boundary), its home space, then [s+0x40] the caller's
    // pointer to the finished object.
    let words = [l.ctor_ret, building, l.dtor_ret, 0, 0, 0, 0, 0, done];
    let bytes = stack(&words);
    let regions = [
        (done, od.as_slice()),
        (building, ob.as_slice()),
        (s, bytes.as_slice()),
    ];
    let walked = heaps(vec![
        block(done, 0x20, BlockState::Busy),
        block(building, 0x20, BlockState::Busy),
    ]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x48)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(life_at(&census, building), Some("in_construction"));
    // The outer frame (the destructor's, which stores the head too) holds
    // the finished one: past the home space, so the inner frame does not
    // decide; the outer one does, and its pointer is in its own frame.
    let o = census.objects.iter().find(|o| o.start == done).unwrap();
    assert_eq!(life_name(o), "in_destruction", "{o:?}");
}

/// Ruling R1 (b): a function that stores the head, but not through its
/// incoming `this` (a construction inlined into a caller: the store goes
/// through `operator new`'s result), leaves the object unknown, never in
/// construction.
#[test]
fn an_inlined_construction_is_unknown() {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    // call operator new (rel 0); lea rdx,[vt]; mov [rax],rdx; call park
    let mut b = vec![0x90u8; 0x100];
    b[0..5].copy_from_slice(&[0xe8, 0, 0, 0, 0]);
    let d = (vt.wrapping_sub(text + 5 + 7) as u32).to_le_bytes();
    b[5..12].copy_from_slice(&[0x48, 0x8d, 0x15, d[0], d[1], d[2], d[3]]);
    b[12..15].copy_from_slice(&[0x48, 0x89, 0x10]);
    b[0x20..0x25].copy_from_slice(&[0xe8, 0, 0, 0, 0]);
    let code = code_at(text, &b);
    let prepared = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        stores: vec![VptrStore {
            at: text + 5,
            head: vt,
        }],
        spans: vec![ImageSpan {
            start: text,
            end: text + 0x100,
            executable: true,
            writable: false,
        }],
        functions: vec![FunctionSpan::new(text, Some(text + 0x100))],
        chain_heads: BTreeMap::from([(vt, vec![vt])]),
        ..Prepared::default()
    };
    let a = 0x40_0000u64;
    let oa = object(vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[text + 0x25, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
    let census = run(&regions, &walked, &prepared, &threads, &code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live", "{o:?}");
    assert!(is_unknown(o), "{o:?}");
    assert_eq!(o.exactness.name(), "exact", "a leaf class (fix round G5)");
}

/// Review finding 2: a `lea` of the head the store scan matched, then
/// compared with the object's word and never stored, is not a store: the
/// function says nothing it can prove, and the object is not under
/// construction.
#[test]
fn a_lea_and_a_compare_is_not_a_store() {
    let mut l = lifecycle();
    // The constructor's `mov [rcx], rax` becomes `cmp [rcx], rax`.
    let mut b = vec![0u8; 0x10];
    l.code.read(0x20_0000, &mut b).unwrap();
    b[7..10].copy_from_slice(&[0x48, 0x39, 0x01]);
    l.code.write(0x20_0000, &b).unwrap();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_ne!(life_name(o), "in_construction", "{o:?}");
    assert!(is_unknown(o), "{o:?}");
}

/// Ruling R2, review finding 3: a constructor a destructor calls for a
/// local of another class is in no destructor walk of that class, so an
/// object parked in it is under construction, not destruction.
#[test]
fn a_constructor_called_from_a_destructor_is_not_a_destructor_for_its_object() {
    let mut l = lifecycle();
    // The constructor is in the walk of another class only.
    let other = 0x10_0800u64;
    l.prepared.destructor_classes =
        BTreeMap::from([(0x20_0100, vec![l.vt]), (0x20_0000, vec![other])]);
    l.prepared.destructors = vec![0x20_0000, 0x20_0100];
    l.prepared.chain_heads = BTreeMap::from([(l.vt, vec![l.vt]), (other, vec![other])]);
    assert!(l.prepared.is_destructor(0x20_0000));
    assert!(!l.prepared.destructor_for(0x20_0000, l.vt));
    assert!(l.prepared.destructor_for(0x20_0100, l.vt));
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(life_at(&census, a), Some("in_construction"));
}

/// Ruling R3: an array whose element has a polymorphic member: every
/// object at an element's start (the cookie's count gives the size) is an
/// array element, and each member inside is embedded.
#[test]
fn a_cookie_array_whose_element_has_a_polymorphic_member() {
    let (cell, member) = (0x10_0000u64, 0x10_0100u64);
    let arr = 0x50_0000u64;
    // count 3; each element 0x20: [vptr cell][z][member vptr][k].
    let mut bytes = vec![0u8; 8 + 3 * 0x20];
    bytes[0..8].copy_from_slice(&3u64.to_le_bytes());
    for k in 0..3 {
        let e = 8 + k * 0x20;
        bytes[e..e + 8].copy_from_slice(&cell.to_le_bytes());
        bytes[e + 8] = 1;
        bytes[e + 0x10..e + 0x18].copy_from_slice(&member.to_le_bytes());
        bytes[e + 0x18] = 6;
    }
    let regions = [(arr, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![head(cell, cell, 0, 1), head(member, member, 0, 1)]);
    let walked = heaps(vec![block(arr, bytes.len() as u64, BlockState::Busy)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    for k in 0..3u64 {
        let e = arr + 8 + k * 0x20;
        let o = census.objects.iter().find(|o| o.start == e).unwrap();
        assert_eq!(
            (o.state.name(), o.location.name()),
            ("array_element", "array"),
            "{o:?}"
        );
        let m = census.objects.iter().find(|o| o.start == e + 0x10).unwrap();
        assert_eq!(
            (m.state.name(), m.location.name()),
            ("embedded", "embedded"),
            "{m:?}"
        );
    }
}

/// Ruling R3, review finding 7: a header word pointing at a live slot is
/// not a free list (its first word is the object's vptr, not a link): the
/// slot stays live.
#[test]
fn a_header_pointer_to_a_live_slot_is_not_a_free_list() {
    let vt = 0x10_0000u64;
    let pool = 0x60_0000u64;
    let mut bytes = vec![0u8; 0x80];
    let (slot0, slot1) = (pool + 0x20, pool + 0x40);
    bytes[8..16].copy_from_slice(&slot1.to_le_bytes());
    for at in [0x20usize, 0x40] {
        bytes[at..at + 8].copy_from_slice(&vt.to_le_bytes());
        bytes[at + 8] = 1;
    }
    let regions = [(pool, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![head(vt, vt, 0, 1)]);
    let walked = heaps(vec![block(pool, 0x80, BlockState::Busy)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    for slot in [slot0, slot1] {
        let o = census.objects.iter().find(|o| o.start == slot).unwrap();
        assert_eq!(
            (o.state.name(), o.location.name()),
            ("live", "pool"),
            "{o:?}"
        );
        // The pool's busy block does not say the slot is in use.
        assert_eq!(o.tier.name(), "candidate", "{o:?}");
    }
}

/// Ruling R4: objects in a block no object starts at (a structure, a byte
/// buffer: a member and a copied image are byte for byte alike) are
/// embedded and held to the candidate tier, an MI image included.
#[test]
fn a_non_polymorphic_container_holds_embedded_candidates() {
    let primary = 0x10_0000u64;
    let second = 0x10_0010u64;
    let buf = 0x40_0000u64;
    let mut bytes = vec![0u8; 0x60];
    // A plain word at the start, then a two-vfptr image at +0x10.
    bytes[0..8].copy_from_slice(&0x1234u64.to_le_bytes());
    bytes[0x10..0x18].copy_from_slice(&primary.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&second.to_le_bytes());
    bytes[0x28] = 1;
    let regions = [(buf, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![
        head(primary, primary, 0, 2),
        head(second, primary, 0x10, 2),
    ]);
    let walked = heaps(vec![block(buf, 0x60, BlockState::Busy)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    let o = census
        .objects
        .iter()
        .find(|o| o.start == buf + 0x10)
        .unwrap();
    assert_eq!(
        (o.state.name(), o.location.name(), o.tier.name()),
        ("embedded", "embedded", "candidate"),
        "{o:?}"
    );
}

/// Ruling R5: a stale object is "at least" the class its stale vptr names,
/// even with every table of the class found.
#[test]
fn a_stale_object_is_at_least() {
    let primary = 0x10_0000u64;
    let second = 0x10_0010u64;
    let freed = 0x40_0000u64;
    let mut bytes = vec![0u8; 0x40];
    bytes[0..8].copy_from_slice(&primary.to_le_bytes());
    bytes[0x10..0x18].copy_from_slice(&second.to_le_bytes());
    let regions = [(freed, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![
        head(primary, primary, 0, 2),
        head(second, primary, 0x10, 2),
    ]);
    let walked = heaps(vec![block(freed, 0x40, BlockState::Free)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    let o = census.objects.iter().find(|o| o.start == freed).unwrap();
    assert_eq!(
        (o.state.name(), o.exactness.name()),
        ("stale", "at_least"),
        "{o:?}"
    );
    assert_eq!(o.class_vftable, primary);
    assert_ne!(o.tier.name(), "proven");
}

/// Ruling R6: proven needs the class exact, a legal start and every vptr in
/// the block; a range listed twice is one hit, not MI.
#[test]
fn proven_needs_exact_a_legal_start_and_distinct_hits() {
    let primary = 0x10_0000u64;
    let second = 0x10_0010u64;
    let obj = 0x40_0000u64;
    let mut bytes = vec![0u8; 0x40];
    bytes[0..8].copy_from_slice(&primary.to_le_bytes());
    bytes[0x10..0x18].copy_from_slice(&second.to_le_bytes());
    bytes[0x18] = 1;
    let heads3 = vec![head(primary, primary, 0, 2), head(second, primary, 0x10, 2)];
    let tier = |regions: &[(u64, &[u8])], blocks: Vec<HeapBlock>, heads: Vec<VftableHead>| {
        let census = run_certified(
            regions,
            &heaps(blocks),
            &Prepared::from_heads(heads),
            &OwnedMemory::new(),
        );
        census
            .objects
            .iter()
            .find(|o| o.start == obj)
            .map(|o| o.tier.name())
    };
    let regions = [(obj, bytes.as_slice())];
    assert_eq!(
        tier(
            &regions,
            vec![block(obj, 0x40, BlockState::Busy)],
            heads3.clone()
        ),
        Some("proven")
    );
    // A class of three tables, two found: not exact.
    let mut partial = heads3.clone();
    for h in &mut partial {
        h.class_tables = 3;
    }
    assert_ne!(
        tier(&regions, vec![block(obj, 0x40, BlockState::Busy)], partial),
        Some("proven")
    );
    // The block ends before the second vptr.
    assert_ne!(
        tier(
            &regions,
            vec![block(obj, 0x10, BlockState::Busy)],
            heads3.clone()
        ),
        Some("proven")
    );
    // One vptr, its range listed twice: one hit, no MI.
    let one = vec![head(primary, primary, 0, 1)];
    let mut single = bytes.clone();
    single[0x10..0x18].fill(0);
    let regions2 = [(obj, single.as_slice()), (obj, single.as_slice())];
    let census = run(
        &regions2,
        &heaps(vec![block(obj, 0x40, BlockState::Busy)]),
        &Prepared::from_heads(one),
        &[],
        &OwnedMemory::new(),
    );
    let o = census.objects.iter().find(|o| o.start == obj).unwrap();
    assert!(!o.proofs.iter().any(|p| p.name() == "object.mi"), "{o:?}");
    assert_ne!(o.tier.name(), "proven");
}

/// Ruling R7: an object's own location is no pointer to it. A stack
/// object nothing points to is not reached; a word elsewhere equal to its
/// start or to a vptr's address is.
#[test]
fn reach_is_from_a_pointer_not_from_the_location() {
    let vt = 0x10_0000u64;
    let s = 0x30_0000u64;
    let words = stack(&[0, vt, 1, 0]);
    let regions = [(s, words.as_slice())];
    let prepared = Prepared::from_heads(vec![head(vt, vt, 0, 1)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x20)).with_context(s, vec![])];
    let census = run(
        &regions,
        &heaps(vec![]),
        &prepared,
        &threads,
        &OwnedMemory::new(),
    );
    let o = census.objects.iter().find(|o| o.start == s + 8).unwrap();
    assert!(
        !o.proofs
            .iter()
            .any(|p| p.name().starts_with("object.reach")),
        "{o:?}"
    );
    assert_eq!(
        o.tier.name(),
        "candidate",
        "a stack object alone is one proof"
    );
    let words = stack(&[0, vt, 1, s + 8]);
    let regions = [(s, words.as_slice())];
    let census = run(
        &regions,
        &heaps(vec![]),
        &prepared,
        &threads,
        &OwnedMemory::new(),
    );
    let o = census.objects.iter().find(|o| o.start == s + 8).unwrap();
    assert!(
        o.proofs.iter().any(|p| p.name() == "object.reach.stack"),
        "{o:?}"
    );
    assert_eq!(
        o.tier.name(),
        "candidate",
        "a reach proof is not counted toward the tier"
    );
}

/// A module whose scanned sections the memory does not hold is named; one
/// whose sections all read is not.
#[test]
fn a_scanned_section_the_memory_lacks_is_named() {
    let base = 0x50_0000u64;
    let mut headers = vec![0u8; 0x1000];
    headers[0] = b'M';
    headers[1] = b'Z';
    headers[0x3c] = 0x40;
    headers[0x40..0x44].copy_from_slice(b"PE\0\0");
    headers[0x46] = 2;
    headers[0x54] = 0xe0;
    let table = 0x40 + 0x18 + 0xe0;
    let rows: [(&[u8], u32, u32); 2] = [(b".rdata", 0x1000, 0x1000), (b".data", 0x2000, 0x2000)];
    for (i, (name, rva, size)) in rows.into_iter().enumerate() {
        let row = table + i * 40;
        headers[row..row + name.len()].copy_from_slice(name);
        headers[row + 8..row + 12].copy_from_slice(&size.to_le_bytes());
        headers[row + 12..row + 16].copy_from_slice(&rva.to_le_bytes());
    }
    let scanned = vec![".rdata".to_string(), ".data".to_string()];
    let mut memory = OwnedMemory::new();
    memory.map(base, 0x2000, Permission::ALL).unwrap();
    memory.write(base, &headers).unwrap();
    memory.map(base + 0x3000, 0x1000, Permission::ALL).unwrap();
    assert_eq!(
        super::dump::unread_scanned(&memory, base, &scanned),
        vec!["`.data` (0x1000 of 0x2000 bytes)".to_string()]
    );
    memory.map(base + 0x2000, 0x1000, Permission::ALL).unwrap();
    assert!(super::dump::unread_scanned(&memory, base, &scanned).is_empty());
}

/// The judge's hot spot, before: every object walked every word of every
/// thread that held it and decoded each code word again, objects × stack
/// words × decodes. Fifty thousand objects held by one thread whose live
/// stack has four thousand code words before the constructor's return
/// address: every object is under construction, and the census decoded
/// each distinct code word once for the stack, not once per object.
#[test]
fn a_long_stack_is_analysed_once_for_every_object_it_holds() {
    const OBJECTS: u64 = 50_000;
    const PASSING: u64 = 4_000;
    const DISTINCT: u64 = 200;
    let l = lifecycle();
    let text = 0x20_0000u64;
    let heap = 0x100_0000u64;
    let mut heap_bytes = vec![0u8; (OBJECTS * 0x20) as usize];
    let mut blocks = Vec::new();
    for k in 0..OBJECTS {
        let o = (k * 0x20) as usize;
        heap_bytes[o..o + 8].copy_from_slice(&l.vt.to_le_bytes());
        heap_bytes[o + 8] = 1;
        blocks.push(block(heap + k * 0x20, 0x20, BlockState::Busy));
    }
    // Innermost: code words inside the constructor that no call precedes,
    // then its return address, then a pointer to every object.
    let mut words: Vec<u64> = (0..PASSING).map(|k| text + 0x20 + k % DISTINCT).collect();
    words.push(l.ctor_ret);
    words.extend((0..OBJECTS).map(|k| heap + k * 0x20));
    let s = 0x3000_0000u64;
    let bytes = stack(&words);
    let regions = [(heap, heap_bytes.as_slice()), (s, bytes.as_slice())];
    let threads = [ThreadRoots::new(1, 8, (s, s + bytes.len() as u64)).with_context(s, vec![])];
    let census = run(&regions, &heaps(blocks), &l.prepared, &threads, &l.code);
    assert_eq!(census.objects.len(), OBJECTS as usize);
    assert!(
        census
            .objects
            .iter()
            .all(|o| life_name(o) == "in_construction"),
        "{:?}",
        census
            .objects
            .iter()
            .find(|o| life_name(o) != "in_construction")
    );
    assert!(
        refusals_but_certificate(&census).is_empty(),
        "{:?}",
        census.refusals
    );

    let mut sorted = regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let (stacks, short, _) = read_stacks(&threads, &Mem { regions: &sorted });
    assert!(!short);
    let life = super::LifeAnalysis::new(
        &l.prepared,
        &stacks,
        short,
        &l.code,
        &HashSet::from([l.vt]),
        &crate::cancel::Checkpoint::never(),
    )
    .unwrap();
    assert_eq!(
        life.addresses,
        DISTINCT as usize + 1,
        "each distinct code word is decoded once"
    );
    // A measured extent names each function, so no flow is decoded to find
    // which one a return address is in. Ruling R1 (b) then reads the one
    // deciding function's own flow, to prove it stores the head through its
    // incoming `this`: one data-flow pass, bounded by that function's
    // length, whatever the number of objects it decides for — the judge is
    // built before any object is looked at, and [`LifeAnalysis::new`] never
    // sees them.
    const CTOR_BYTES: u64 = 0x100;
    assert!(
        (1..=3 * CTOR_BYTES).contains(&life.steps),
        "one flow of the one deciding function, not one per object: {}",
        life.steps
    );
}

/// Past [`MAX_CODE_ADDRESSES`] distinct code words the frames are not
/// analysed: the object the thread holds is unknown, not live, and the
/// refusal names the ceiling.
#[test]
fn past_the_code_address_ceiling_a_held_object_is_unknown() {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    let len = (MAX_CODE_ADDRESSES as u64 + 0x1000).next_multiple_of(0x1000);
    // One measured function that stores the vftable through its incoming
    // `this` (`lea rax, [rip+vt]; mov [rcx], rax`, ruling R1 (b)), then
    // nops, with one call at +0x10 and a `ret` after it: a flow the decoder
    // cuts short proves nothing (task K2 fix round G3, C2), so the function
    // ends where its flow does.
    let mut b = vec![0x90u8; len as usize];
    b[0..7].copy_from_slice(&lea_rax(text, vt));
    b[7..10].copy_from_slice(&[0x48, 0x89, 0x01]);
    b[0x10] = 0xe8;
    b[0x11..0x15].copy_from_slice(&0u32.to_le_bytes());
    b[0x15] = 0xc3;
    let code = code_at(text, &b);
    let prepared = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        stores: vec![VptrStore { at: text, head: vt }],
        spans: vec![ImageSpan {
            start: text,
            end: text + len,
            executable: true,
            writable: false,
        }],
        functions: vec![FunctionSpan::new(text, Some(text + len))],
        chain_heads: BTreeMap::from([(vt, vec![vt])]),
        // A destructor walk covers the class: a store through `this` is then
        // a constructor's (task K2 fix round G3, C3).
        seeded_classes: vec![vt],
        ..Prepared::default()
    };
    let a = 0x4000_0000u64;
    let oa = object(vt);
    // Two threads: the first holds most of the distinct code words; the
    // second the rest, past the ceiling, then the constructor's return
    // address and the object.
    let first: Vec<u64> = (0..200_000u64).map(|k| text + 0x20 + k).collect();
    let mut second: Vec<u64> = (200_000..MAX_CODE_ADDRESSES as u64 + 16)
        .map(|k| text + 0x20 + k)
        .collect();
    second.push(text + 0x15);
    second.push(a);
    let (s1, s2) = (0x3000_0000u64, 0x3800_0000u64);
    let (b1, b2) = (stack(&first), stack(&second));
    let regions = [(a, oa.as_slice()), (s1, b1.as_slice()), (s2, b2.as_slice())];
    let threads = [
        ThreadRoots::new(1, 8, (s1, s1 + b1.len() as u64)).with_context(s1, vec![]),
        ThreadRoots::new(2, 8, (s2, s2 + b2.len() as u64)).with_context(s2, vec![]),
    ];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let census = run(&regions, &walked, &prepared, &threads, &code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live");
    assert!(is_unknown(o), "{o:?}");
    let capped: Vec<_> = census
        .refusals
        .iter()
        .map(|r| (r.code, r.subject.as_str()))
        .collect();
    assert_eq!(
        capped,
        vec![
            (CENSUS_ANALYSIS_CAPPED, "return addresses"),
            (CENSUS_LIFECYCLE_UNDECIDED, "thread 2 64-bit lifecycle"),
        ]
    );
    // Below the ceiling the same thread decides.
    let threads = [ThreadRoots::new(2, 8, (s2, s2 + b2.len() as u64)).with_context(s2, vec![])];
    let census = run(&regions, &walked, &prepared, &threads, &code);
    assert_eq!(life_at(&census, a), Some("in_construction"));
    assert!(
        refusals_but_certificate(&census).is_empty(),
        "{:?}",
        census.refusals
    );
}

/// A preparation that stopped short leaves every held object unknown, and
/// its refusal is the census's.
#[test]
fn a_preparation_cut_short_judges_nothing_and_says_so() {
    let mut l = lifecycle();
    l.prepared.refusals.push(refused(
        CENSUS_ANALYSIS_CAPPED,
        "vptr stores",
        "the store scan stopped",
    ));
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live");
    assert!(is_unknown(o), "{o:?}");
    assert_eq!(census.refusals.len(), 2, "{:?}", census.refusals);
    assert_eq!(census.refusals[0].subject, "vptr stores");
    assert_eq!(census.refusals[1].subject, "thread 1 64-bit lifecycle");
    assert!(
        census.refusals[1]
            .message
            .contains("the preparation stopped short"),
        "{}",
        census.refusals[1].message
    );
}

/// The stack index answers as a walk of the threads in order did: the
/// first thread whose live part holds an address, else a returned frame
/// when any stack holds it.
#[test]
fn the_stack_index_answers_as_the_walk_of_the_threads() {
    let words = |range: (u64, u64), whole: (u64, u64), bounded: bool| StackWords {
        thread_id: 0,
        width: 8,
        range,
        whole,
        bounded,
        unbounded_because: None,
        words: Vec::new(),
        registers: Vec::new(),
        ip: None,
        read_whole: true,
        sp_known: bounded,
    };
    let stacks = [
        words((0x1800, 0x2000), (0x1000, 0x2000), true),
        // Overlaps the first: the first in thread order wins.
        words((0x1000, 0x3000), (0x1000, 0x3000), false),
        // Empty live part.
        words((0x5000, 0x5000), (0x4000, 0x5000), true),
    ];
    let places = StackPlaces::new(&stacks);
    let at = |a: u64| match places.at(8, a) {
        OnStack::Off => "off",
        OnStack::Returned => "returned",
        OnStack::Live(true) => "bounded",
        OnStack::Live(false) => "unbounded",
    };
    assert_eq!(at(0xfff), "off");
    assert_eq!(at(0x1000), "unbounded");
    assert_eq!(at(0x1900), "bounded");
    assert_eq!(at(0x2000), "unbounded");
    assert_eq!(at(0x3000), "off");
    assert_eq!(at(0x4800), "returned");
    assert_eq!(at(0x5000), "off");
    assert!(
        matches!(places.at(4, 0x1900), OnStack::Off),
        "another width"
    );
}

/// An unbounded stack's object is isolated when no other stack object is
/// within a page of it, by its neighbours in start order.
#[test]
fn an_isolated_unbounded_stack_object_is_found_by_its_neighbours() {
    let draft = |start: u64, bounded: bool| Draft {
        width: 8,
        start,
        class_key: 0,
        seen_head: 0,
        head_vas: Vec::new(),
        heads: Vec::new(),
        vptr_at: Vec::new(),
        exactness: ClassExactness::Exact,
        state: ObjectState::Live,
        location: ObjectLocation::Stack,
        place: Place::Stack,
        bounded,
        proofs: Vec::new(),
        user: None,
        user_size: None,
        conflict: false,
        legal: true,
        capped: false,
        withheld: false,
    };
    let starts = [0x1000u64, 0x1800, 0x5000, 0x9000];
    assert!(!isolated_unbounded_stack(&draft(0x1000, false), &starts));
    assert!(!isolated_unbounded_stack(&draft(0x1800, false), &starts));
    assert!(isolated_unbounded_stack(&draft(0x5000, false), &starts));
    assert!(isolated_unbounded_stack(&draft(0x9000, false), &starts));
    assert!(
        !isolated_unbounded_stack(&draft(0x5000, true), &starts),
        "bounded"
    );
    assert!(
        !isolated_unbounded_stack(&draft(0x5000, false), &[0x5000]),
        "alone: nothing to be isolated from"
    );
}

/// The isolated-stack rule, end to end: the object it withholds is counted
/// and named (`PE0196`).
#[test]
fn an_isolated_unbounded_stack_object_is_counted_and_named() {
    let vt = 0x10_0000u64;
    let s = 0x3000_0000u64;
    // Two objects a page apart, so the far one is isolated and the near pair
    // is not; the thread has no stack pointer, so the stack is unbounded.
    let mut bytes = vec![0u8; 0x4000];
    for at in [0usize, 0x40, 0x3000] {
        bytes[at..at + 8].copy_from_slice(&vt.to_le_bytes());
        bytes[at + 8] = 1;
    }
    let regions = [(s, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![head(vt, vt, 0, 1)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x4000))];
    let census = run(
        &regions,
        &heaps(Vec::new()),
        &prepared,
        &threads,
        &OwnedMemory::new(),
    );
    assert_eq!(
        census.objects.iter().map(|o| o.start).collect::<Vec<_>>(),
        vec![s, s + 0x40]
    );
    let said = census
        .refusals
        .iter()
        .find(|r| r.code == crate::diagnostics::CENSUS_OBJECT_SUPPRESSED)
        .unwrap_or_else(|| panic!("{:?}", census.refusals));
    assert_eq!(said.subject, "isolated stack objects");
    assert!(
        said.message.contains(&format!("64-bit {:#x}", s + 0x3000)),
        "{}",
        said.message
    );
}

/// Every world the census drops is said by name: a TEB that does not prove,
/// a `StackBase`/`StackLimit` the dump does not hold, and a limit at or above
/// the base (task K2 stage GREEN part 2 — each was a silent `continue`).
#[test]
fn a_world_the_census_drops_says_why() {
    use crate::teb_worlds::{MemoryWords, TebWidth};
    const PAGE: u64 = 0x37_4000;
    let layout = TebWidth::Bits64.layout();
    let say = |memory: &OwnedMemory, teb: u64| {
        super::dump::world_stack(&MemoryWords(memory), 7, teb, TebWidth::Bits64)
    };

    // A TEB that does not prove at this width: its self-pointer is zero.
    let mut unproven = OwnedMemory::new();
    unproven.map(PAGE, 0x1000, Permission::ALL).unwrap();
    let why = say(&unproven, PAGE).expect_err("the self-pointer is zero");
    assert!(why.contains("is not proven"), "{why}");

    // A proven TEB whose StackBase and StackLimit the dump does not hold:
    // its self-pointer is the page's first word and the TIB's two pointers
    // sit on the page below, which the dump lacks.
    let apart = PAGE - 0x30;
    assert!(layout.stack_base(apart) < PAGE && layout.stack_limit(apart) < PAGE);
    let mut edge = OwnedMemory::new();
    edge.map(PAGE, 0x1000, Permission::ALL).unwrap();
    edge.write_u64(apart + 0x30, apart).unwrap();
    let why = say(&edge, apart).expect_err("the TIB is not captured");
    assert!(
        why.contains("does not hold StackBase or StackLimit"),
        "{why}"
    );

    // A proven TEB whose StackLimit is not below its StackBase.
    let mut memory = OwnedMemory::new();
    memory.map(PAGE, 0x1000, Permission::ALL).unwrap();
    memory.write_u64(PAGE + 0x30, PAGE).unwrap();
    let why = say(&memory, PAGE).expect_err("StackLimit 0 is not below StackBase 0");
    assert!(why.contains("which is no stack"), "{why}");

    // And the stack the TEB names, read.
    memory
        .write_u64(layout.stack_base(PAGE), 0x4000_0000)
        .unwrap();
    memory
        .write_u64(layout.stack_limit(PAGE), 0x3fff_0000)
        .unwrap();
    assert_eq!(say(&memory, PAGE).unwrap(), (0x3fff_0000, 0x4000_0000));
}

/// Code the dump and the module files do not supply whole (`PE0195`): a
/// thread frame whose return address lies in it decides nothing, so the
/// object it holds is `live` with `object.lifecycle.unknown` rather than
/// `in_construction`. Two shapes: the store is in the unread bytes (so the
/// census never found it), and the store is known but the frame is in the
/// unread section.
#[test]
fn code_the_dump_does_not_hold_leaves_a_held_objects_lifecycle_unknown() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let sa = 0x30_0000u64;
    let stack_a = stack(&[l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (sa, stack_a.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (sa, sa + 0x10)).with_context(sa, vec![])];
    let unknown = |prepared: &Prepared, what: &str| {
        let census = run(&regions, &walked, prepared, &threads, &l.code);
        let o = census.objects.iter().find(|o| o.start == a).unwrap();
        assert_eq!(o.state.name(), "live", "{what}");
        assert!(is_unknown(o), "{what}: {:?}", o.proofs);
        assert_ne!(
            o.tier.name(),
            "proven",
            "{what}: an unknown lifecycle is not proven"
        );
    };
    // (a) The store is in the unread bytes, so the catalog holds none: "no
    // store of this head" is then no answer at all.
    let mut no_stores = l.prepared.clone();
    no_stores.stores.clear();
    no_stores.unread_code = vec![(0x20_0000, 0x20_0200)];
    unknown(&no_stores, "the store is in code the dump does not hold");
    // (b) The stores are known and the deciding frame is in the unread
    // section.
    let mut unread = l.prepared.clone();
    unread.unread_code = vec![(0x20_0000, 0x20_0100)];
    unknown(&unread, "the frame is in code the dump does not hold");
    // Without the unread range the same inputs decide.
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(life_at(&census, a), Some("in_construction"));
}

/// A head whose width is neither 4 nor 8 is refused by name before a word is
/// read: `VftableHead::primary(head, 1..=3)` used to panic in the scan's word
/// reader (task K2 stage GREEN part 2, the review's public-API panic).
#[test]
fn a_head_of_a_width_that_is_not_four_or_eight_is_refused_not_read() {
    let vt = 0x10_0000u64;
    let obj = 0x40_0000u64;
    let bytes = object(vt);
    let regions = [(obj, bytes.as_slice())];
    let walked = heaps(vec![block(obj, 0x20, BlockState::Busy)]);
    for width in [1u8, 2, 3, 5, 16] {
        let prepared = Prepared::from_heads(vec![VftableHead::primary(vt, width)]);
        let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
        assert!(census.objects.is_empty(), "width {width}");
        let said = census
            .refusals
            .iter()
            .find(|r| r.subject == "vftable head width")
            .unwrap_or_else(|| panic!("width {width}: {:?}", census.refusals));
        assert_eq!(said.code, CENSUS_ANALYSIS_CAPPED);
        assert!(said.message.contains(&format!("width {width}")), "{said}");
    }
    // 4 and 8 are read as before, and say nothing.
    let prepared = Prepared::from_heads(vec![VftableHead::primary(vt, 8)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    assert_eq!(state_at(&census, obj), Some("live"));
    assert!(
        refusals_but_certificate(&census).is_empty(),
        "{:?}",
        census.refusals
    );
}

/// A thread handed in for a world whose pointer is neither 4 nor 8 bytes
/// wide is said by name, not passed over.
#[test]
fn a_thread_world_of_an_odd_width_is_named() {
    let vt = 0x10_0000u64;
    let obj = 0x40_0000u64;
    let bytes = object(vt);
    let regions = [(obj, bytes.as_slice())];
    let walked = heaps(vec![block(obj, 0x20, BlockState::Busy)]);
    let prepared = Prepared::from_heads(vec![head(vt, vt, 0, 1)]);
    let threads = [ThreadRoots::new(9, 2, (0x3000, 0x4000))];
    let census = run(&regions, &walked, &prepared, &threads, &OwnedMemory::new());
    let said = census
        .refusals
        .iter()
        .find(|r| r.subject == "thread 9 world of width 2")
        .unwrap_or_else(|| panic!("{:?}", census.refusals));
    assert_eq!(said.code, CENSUS_ANALYSIS_CAPPED);
}

/// A stack the dump holds one page of, declared four megabytes long: the
/// words the dump does not hold cost no budget, so the page that is there is
/// read and nothing is said. Before task K2 stage GREEN part 2 the gap spent
/// [`MAX_STACK_WORDS`] on words that are not there, the captured page was
/// never reached, and every lifecycle in the dump went unknown.
#[test]
fn a_sparse_stack_spends_its_budget_on_the_words_the_dump_holds() {
    let low = 0x3000_0000u64;
    let high = low + 0x40_0000;
    let top = high - 0x1000;
    let words = stack(&[0xaau64; 0x200]);
    assert_eq!(words.len(), 0x1000);
    let regions = [(top, words.as_slice())];
    let mut sorted = regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let threads = [ThreadRoots::new(1, 8, (low, high)).with_context(low, vec![])];
    let (stacks, short, odd) = read_stacks(&threads, &Mem { regions: &sorted });
    assert!(odd.is_empty());
    assert!(!short, "the gap is skipped, not charged");
    assert_eq!(stacks[0].words.len(), 0x200);
    assert_eq!(stacks[0].words[0], (top, 0xaa));
}

/// **A5, the security review's cap defeat in `dump.rs`.** The heavy work per
/// module is bounded per module, so the total was `records × per-module
/// ceiling` and the record count is the dump's own. The ceiling is now across
/// modules — and it cuts the tail, not the head: a hostile prefix of records
/// the dump holds nothing at does not starve the modules that have types.
///
/// Measured here as a work count, not a time: with a budget of four modules,
/// how many of the records that have evidence are analysed, in list order and
/// in evidence order.
#[test]
fn the_modules_with_evidence_are_analysed_first_and_the_ceiling_cuts_the_tail() {
    use super::dump::{ModuleEvidence, Record, rank_and_cut};
    let record = |path: &str, base: u64, evidence| Record {
        path: path.to_string(),
        base,
        size: 0x1000,
        evidence,
        rank: 0,
    };
    // Six records the dump holds nothing at, then four that carry types.
    let mut records: Vec<Record> = (0..6)
        .map(|i| {
            record(
                &format!("bogus{i}.dll"),
                0x1_0000 + i * 0x1000,
                ModuleEvidence::Nothing,
            )
        })
        .collect();
    for (i, name) in ["a.dll", "b.dll", "c.dll", "d.dll"].into_iter().enumerate() {
        records.push(record(
            name,
            0x10_0000 + i as u64 * 0x1000,
            ModuleEvidence::Directories,
        ));
    }
    let with_types = |order: &[usize]| -> usize {
        order
            .iter()
            .filter(|&&i| records[i].evidence == ModuleEvidence::Directories)
            .count()
    };
    // In list order, a budget of four reaches none of them.
    let list_order: Vec<usize> = (0..4).collect();
    assert_eq!(with_types(&list_order), 0, "list order: the prefix starves");
    // In evidence order it reaches all four.
    let (take, cut) = rank_and_cut(&records, 4, u64::MAX);
    assert_eq!(take.len(), 4);
    assert_eq!(
        with_types(&take),
        4,
        "evidence order: the ceiling cuts the tail"
    );
    assert_eq!(cut.len(), 6);
    assert_eq!(
        cut,
        vec![0, 1, 2, 3, 4, 5],
        "the cut ones are named by index"
    );

    // The byte ceiling cuts the same way, and one image at one base is
    // analysed once however many records name it.
    let (take, cut) = rank_and_cut(&records, usize::MAX, 0x2000);
    assert_eq!(with_types(&take), 2);
    assert_eq!(cut.len(), 8);
    let mut twice = records;
    twice.push(record(
        "a-again.dll",
        0x10_0000,
        ModuleEvidence::Directories,
    ));
    let (take, cut) = rank_and_cut(&twice, usize::MAX, u64::MAX);
    assert_eq!(take.len(), 10, "the duplicate base is not analysed again");
    assert!(cut.is_empty(), "nor is it cut: it is the same image");

    // Nothing is cut when neither ceiling is reached, which is every corpus
    // cell (125 modules, 354.2 MiB against 1,024 and 4 GiB).
    let (take, cut) = rank_and_cut(&twice, usize::MAX, u64::MAX);
    assert!(cut.is_empty());
    assert_eq!(take.len(), 10);
}

/// The dump's own evidence about a module record, with no file searched.
#[test]
fn a_records_evidence_is_what_the_dump_holds_at_its_base() {
    use super::dump::{ModuleEvidence, evidence_of};
    const BASE: u64 = 0x50_0000;
    let image = |directories: bool| -> OwnedMemory {
        let mut b = vec![0u8; 0x1000];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c] = 0x40;
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        // PE32+ optional header magic at 0x18 past the signature.
        b[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
        if directories {
            // The exception directory (entry 3) has a size.
            let at = 0x40 + 0x18 + 0x70 + 3 * 8 + 4;
            b[at..at + 4].copy_from_slice(&0x100u32.to_le_bytes());
        }
        let mut memory = OwnedMemory::new();
        memory.map(BASE, 0x1000, Permission::ALL).unwrap();
        memory.write(BASE, &b).unwrap();
        memory
    };
    assert_eq!(evidence_of(&image(true), BASE), ModuleEvidence::Directories);
    assert_eq!(evidence_of(&image(false), BASE), ModuleEvidence::Headers);
    let mut plain = OwnedMemory::new();
    plain.map(BASE, 0x1000, Permission::ALL).unwrap();
    assert_eq!(evidence_of(&plain, BASE), ModuleEvidence::Mapped);
    assert_eq!(
        evidence_of(&OwnedMemory::new(), BASE),
        ModuleEvidence::Nothing,
        "a base the dump holds nothing at"
    );
    assert!(ModuleEvidence::Directories > ModuleEvidence::Headers);
    assert!(ModuleEvidence::Headers > ModuleEvidence::Mapped);
    assert!(ModuleEvidence::Mapped > ModuleEvidence::Nothing);
}

/// **A5, the cap defeat in `mod.rs`: a ceiling that reset per unit of
/// attacker-controlled input.** `pointers_in` gave every writable section its
/// own [`MAX_STACK_WORDS`] positions, and the sections come from the modules'
/// own section headers, so `sections × 2^18` iterations were reachable. Worse,
/// the walk over a section the dump does not hold spent **no** budget at all:
/// the census-wide [`MAX_GLOBAL_WORDS`] charged words read, and a hop over a
/// gap read none. The fix charges the hop.
///
/// Measured as a work count: with a budget of five, a walk over islands
/// separated by gaps stops after three words and two hops, not after five
/// words.
#[test]
fn a_gap_hop_spends_the_budget_in_the_reach_test_and_on_the_stacks() {
    let base = 0x5000_0000u64;
    // Four one-word islands, each with a gap after it.
    let word = 0x41u64.to_le_bytes().to_vec();
    let islands: Vec<u64> = (0..4).map(|i| base + i * 0x20).collect();
    let regions: Vec<(u64, &[u8])> = islands.iter().map(|&a| (a, word.as_slice())).collect();
    let mem = Mem { regions: &regions };
    let starts = HashSet::new();

    let (_, short) = pointers_in_under(&mem, &[(base, base + 0x80)], &starts, 5, &never()).unwrap();
    assert!(short, "three reads and two hops spend a budget of five");
    let (_, short) =
        pointers_in_under(&mem, &[(base, base + 0x80)], &starts, 64, &never()).unwrap();
    assert!(!short, "a budget that covers it");

    // The same on a stack: a hop costs one word of the stack budget, so a
    // sparse stack is still read and `threads × captured ranges` hops are not
    // free.
    let threads = [ThreadRoots::new(1, 8, (base, base + 0x80)).with_context(base, vec![])];
    let (stacks, short, _) = read_stacks_under(&threads, &mem, 5, u64::MAX);
    assert!(short, "three reads and two hops spend a budget of five");
    assert_eq!(stacks[0].words.len(), 3);
    let (stacks, short, _) = read_stacks_under(&threads, &mem, 64, u64::MAX);
    assert!(!short);
    assert_eq!(stacks[0].words.len(), 4);
}

/// The reach test has one ceiling over every section, and it is said. The
/// per-section share it had instead (the review's A4 finding and A5's cap
/// defeat here) is gone: it was reached by a real `.data` on every corpus
/// cell, so saying it would have put a `PE0194` on every dump and stood in
/// the comparator as "the census refused its analysis".
#[test]
fn the_reach_tests_one_ceiling_is_said_and_there_is_no_per_section_share() {
    let base = 0x5000_0000u64;
    let bytes = vec![0u8; 0x1000];
    let regions = [(base, bytes.as_slice())];
    let mem = Mem { regions: &regions };
    let starts = HashSet::from([base]);
    // A section longer than the old per-section share, with the whole budget:
    // read, and nothing said.
    let long = (MAX_STACK_WORDS * 4) + 0x40;
    let (_, short) = pointers_in(&mem, &[(base, base + long)], &starts, &never()).unwrap();
    assert!(!short, "one section does not reach a ceiling of its own");
    // The one ceiling, reached: said.
    let (_, short) =
        pointers_in_under(&mem, &[(base, base + 0x1000)], &starts, 4, &never()).unwrap();
    assert!(short, "the census-wide budget, spent");
    let (_, short) =
        pointers_in_under(&mem, &[(base, base + 0x1000)], &starts, 1 << 20, &never()).unwrap();
    assert!(!short);
}

/// The pool test reads only the words the dump holds between a block's
/// start and its first object: a range it lacks is stepped over, on the
/// block's stride.
#[test]
fn a_pool_header_is_read_over_the_captured_ranges_only() {
    let user = 0x10_0000u64;
    let first = user + 0x30;
    let mut a = vec![0u8; 0x10];
    a[8..16].copy_from_slice(&(first + 0x40).to_le_bytes());
    let mut b = vec![0u8; 0x10];
    b[0..8].copy_from_slice(&(first + 0x20).to_le_bytes());
    // [user, +0x10) captured, [+0x10, +0x18) not, [+0x18, +0x28) captured.
    let regions = [(user, a.as_slice()), (user + 0x18, b.as_slice())];
    let mem = Mem { regions: &regions };
    let mut left = 100;
    let slots = header_slots(&mem, user, first, 8, &mut left).unwrap();
    assert_eq!(
        slots.into_iter().collect::<Vec<_>>(),
        vec![first + 0x20, first + 0x40]
    );
    assert_eq!(
        left,
        100 - 4 - 1,
        "four words held, two in each range, and one for the hop over the gap between them: a hop is work a hostile dump can ask for once per block per captured range, so it spends the budget (A5)"
    );
    let mut left = 3;
    assert!(header_slots(&mem, user, first, 8, &mut left).is_none());
}

// ---- Task K2 fix round G3: the re-review's findings, one test each ------

/// One measured function at `text` storing `vt` (offset 0) per `bytes`, with
/// `vt`'s class seeded, and an object at `a` held by one thread whose stack
/// is `words`.
fn one_function_census(bytes: &[u8], words: &[u64], seeded: bool) -> (Census, u64) {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    let code = code_at(text, bytes);
    let prepared = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        stores: vec![VptrStore::new(text, vt)],
        spans: vec![ImageSpan::new(text, text + 0x1000, true, false)],
        functions: vec![FunctionSpan::new(text, Some(text + 0x1000))],
        chain_heads: BTreeMap::from([(vt, vec![vt])]),
        seeded_classes: if seeded { vec![vt] } else { Vec::new() },
        ..Prepared::default()
    };
    let a = 0x40_0000u64;
    let oa = object(vt);
    let s = 0x30_0000u64;
    let words: Vec<u64> = words
        .iter()
        .map(|&w| if w == u64::MAX { a } else { w })
        .collect();
    let b = stack(&words);
    let regions = [(a, oa.as_slice()), (s, b.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(3, 8, (s, s + b.len() as u64)).with_context(s, vec![])];
    (run(&regions, &walked, &prepared, &threads, &code), a)
}

/// The object is `object.lifecycle.unknown`, and the `PE0197` naming its
/// thread gives `why`.
fn assert_undecided(census: &Census, a: u64, why: &str) {
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live", "{o:?}");
    assert!(is_unknown(o), "{o:?}");
    let r = census
        .refusals
        .iter()
        .find(|r| r.code == CENSUS_LIFECYCLE_UNDECIDED)
        .unwrap_or_else(|| panic!("{:?}", census.refusals));
    assert_eq!(r.subject, "thread 3 64-bit lifecycle");
    assert!(r.message.contains(why), "{}", r.message);
    assert!(r.message.contains(&format!("{a:#x}")), "{}", r.message);
}

/// `lea rax, [rip+vt]; mov [rcx], rax` at `text`.
fn store_vt() -> Vec<u8> {
    let mut b = lea_rax(0x20_0000, 0x10_0000).to_vec();
    b.extend([0x48, 0x89, 0x01]);
    b
}

/// Fix round G3, C2: a constructor that stores its vptr and parks in a
/// case its flow does not reach (behind an indirect jump through a
/// register, a jump table's shape) is not "stores nothing before the call":
/// it is unknown, and said. So is a call its flow never reaches at all.
#[test]
fn a_call_the_flow_does_not_reach_is_unknown_not_passed() {
    // store; lea rdx,[rip+0x20-0x11]; jmp rdx; ...; 0x20: call; ret
    let mut b = store_vt();
    let d = (0x20u32).wrapping_sub(0x11).to_le_bytes();
    b.extend([0x48, 0x8d, 0x15, d[0], d[1], d[2], d[3]]);
    b.extend([0xff, 0xe2]);
    b.resize(0x20, 0x90);
    b.extend([0xe8, 0, 0, 0, 0, 0xc3]);
    let (census, a) = one_function_census(&b, &[0x20_0025, u64::MAX], true);
    assert_undecided(&census, a, "indirect jump");
    // store; ret; ...; 0x20: call; ret — the call is in no path from the
    // entry.
    let mut b = store_vt();
    b.push(0xc3);
    b.resize(0x20, 0xcc);
    b.extend([0xe8, 0, 0, 0, 0, 0xc3]);
    let (census, a) = one_function_census(&b, &[0x20_0025, u64::MAX], true);
    assert_undecided(&census, a, "not in the deciding function's decoded flow");
    // The same call on the straight path decides.
    let mut b = store_vt();
    b.extend([0xe8, 0, 0, 0, 0, 0xc3]);
    let (census, a) = one_function_census(&b, &[0x20_000f, u64::MAX], true);
    assert_eq!(life_at(&census, a), Some("in_construction"));
}

/// Fix round G3, C2: a call reached only by a backward branch is reached
/// with a state the flow did not follow from the entry: unknown.
#[test]
fn a_call_reached_only_by_a_back_edge_is_unknown() {
    // 0: store (10); 10: jmp +7 -> 19; 12: call (ret 17); 17: ret;
    // 18: nop; 19: jmp -> 12
    let mut b = store_vt();
    b.extend([0xeb, 0x07, 0xe8, 0, 0, 0, 0, 0xc3, 0x90, 0xeb, 0xf7]);
    let (census, a) = one_function_census(&b, &[0x20_0011, u64::MAX], true);
    assert_undecided(&census, a, "did not follow from the entry");
}

/// Fix round G3, C3: a function that stores the vptr through `this` before
/// the call is a constructor only when some destructor walk covers the
/// class; with no deleting destructor found in any slot it is unknown.
#[test]
fn a_class_no_destructor_walk_covers_is_unknown() {
    let mut b = store_vt();
    b.extend([0xe8, 0, 0, 0, 0, 0xc3]);
    let (census, a) = one_function_census(&b, &[0x20_000f, u64::MAX], false);
    assert_undecided(&census, a, "no destructor walk covers");
}

/// Ruling L1: an object the lifecycle analysis says is under construction
/// is a candidate, whatever else proves it; its proofs stay listed.
#[test]
fn a_lifecycle_state_is_a_candidate() {
    let mut b = store_vt();
    b.extend([0xe8, 0, 0, 0, 0, 0xc3]);
    let (census, a) = one_function_census(&b, &[0x20_000f, u64::MAX], true);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(life_name(o), "in_construction");
    assert_eq!(o.tier, ObjectTier::Candidate);

    assert!(o.proofs.contains(&ObjectProof::Heap), "{o:?}");
}

/// Fix round G3, I4: a return address into a module the census has no
/// types in is still a frame boundary. Without it the outer frame's
/// pointer to a finished object read as the inner constructor's own.
#[test]
fn a_return_address_into_a_module_without_types_ends_the_frame() {
    let l = lifecycle();
    let mut code = l.code;
    let other = 0x60_0000u64;
    code.map(other, 0x1000, Permission::ALL).unwrap();
    code.write(other, &[0xe8, 0, 0, 0, 0, 0xc3]).unwrap();
    let done = 0x40_0000u64;
    let od = object(l.vt);
    let s = 0x30_0000u64;
    // [s] the constructor's return; [s+8] a return into the other module;
    // then, past the constructor's home space, the outer frame's pointer.
    let words = [l.ctor_ret, other + 5, 0, 0, 0, 0, 0, done];
    let bytes = stack(&words);
    let regions = [(done, od.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(done, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x40)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &code);
    assert_eq!(
        life_at(&census, done),
        Some("in_construction"),
        "no boundary: the constructor's frame reaches the pointer"
    );
    let mut prepared = l.prepared.clone();
    prepared
        .spans
        .push(ImageSpan::new(other, other + 0x1000, true, false));
    let census = run(&regions, &walked, &prepared, &threads, &code);
    assert_eq!(state_at(&census, done), Some("live"));
    assert!(
        refusals_but_certificate(&census).is_empty(),
        "{:?}",
        census.refusals
    );
}

/// Fix round G3, M5: a word in code the census did not read caps the frames
/// it may hide, not the whole stack: an object whose deciding frame lies
/// below it is still decided; one it may be the frame of is unknown.
#[test]
fn unread_code_leaves_unknown_only_what_it_may_hide() {
    let mut l = lifecycle();
    let unread = 0x70_0000u64;
    l.prepared.unread_code = vec![(unread, unread + 0x1000)];
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    // The unread word outside the constructor's frame and its holder.
    let outer = stack(&[l.ctor_ret, a, 0, 0, 0, 0, 0, unread + 5]);
    let regions = [(a, oa.as_slice()), (s, outer.as_slice())];
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x40)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(life_at(&census, a), Some("in_construction"));
    // The unread word inside: it may be the frame working on the object.
    let inner = stack(&[unread + 5, l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, inner.as_slice())];
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x18)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert!(is_unknown(o), "{o:?}");
    let r = census
        .refusals
        .iter()
        .find(|r| r.code == CENSUS_LIFECYCLE_UNDECIDED)
        .unwrap();
    assert!(r.message.contains("did not read"), "{}", r.message);
}

/// Fix round G3, I3: the deciding frame is found by a binary search over
/// each head's frames, so a stack of thousands of frames storing the head
/// decides the one object it holds by the right frame, the outermost.
#[test]
fn a_deep_stack_of_frames_storing_the_head_decides_by_the_holders_frame() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let mut words = Vec::new();
    for _ in 0..4096 {
        words.extend([l.ctor_ret, 0, 0, 0, 0, 0, 0, 0]);
    }
    words.extend([l.dtor_ret, 0, 0, 0, 0, 0, a]);
    let bytes = stack(&words);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + bytes.len() as u64)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    assert_eq!(life_at(&census, a), Some("in_destruction"));
}

/// Fix round G3, I1: a `size_t` of 1 then a polymorphic member is a
/// structure, not an array of one: the member is embedded, a candidate.
#[test]
fn a_count_of_one_is_not_an_array_cookie() {
    let vt = 0x10_0000u64;
    let block_at = 0x30_0000u64;
    let mut bytes = vec![0u8; 0x18];
    bytes[0..8].copy_from_slice(&1u64.to_le_bytes());
    bytes[8..16].copy_from_slice(&vt.to_le_bytes());
    bytes[16] = 7;
    let regions = [(block_at, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![head(vt, vt, 0, 1)]);
    let walked = heaps(vec![block(block_at, 0x18, BlockState::Busy)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    let o = census
        .objects
        .iter()
        .find(|o| o.start == block_at + 8)
        .unwrap();
    assert_eq!(o.state, ObjectState::Embedded, "{o:?}");
    assert_eq!(o.tier, ObjectTier::Candidate, "{o:?}");
}

/// Fix round G3, I1: objects at one stride past a header, with no free list
/// walked from it, are pool slots held to the candidate tier.
#[test]
fn a_pool_without_a_free_list_is_held_to_the_candidate_tier() {
    let vt = 0x10_0000u64;
    let pool = 0x30_0000u64;
    let mut bytes = vec![0u8; 0x80];
    for slot in [0x20usize, 0x40] {
        bytes[slot..slot + 8].copy_from_slice(&vt.to_le_bytes());
        bytes[slot + 8] = 1;
    }
    let regions = [(pool, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![head(vt, vt, 0, 1)]);
    let walked = heaps(vec![block(pool, 0x80, BlockState::Busy)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    for slot in [0x20u64, 0x40] {
        let o = census
            .objects
            .iter()
            .find(|o| o.start == pool + slot)
            .unwrap();
        assert_eq!(o.location, ObjectLocation::Pool, "{o:?}");
        assert_eq!(o.tier, ObjectTier::Candidate, "{o:?}");
    }
}

/// Fix round G3, I2: `object.heap` is the user start's: a member of a
/// polymorphic owner gets no proof from the owner's block, and a copied
/// vptr word in the owner's byte buffer is an embedded candidate, never
/// observed on the owner's evidence.
#[test]
fn a_member_gets_no_heap_proof_from_its_owner() {
    let (owner, member) = (0x10_0000u64, 0x10_0100u64);
    let block_at = 0x30_0000u64;
    let mut bytes = vec![0u8; 0x40];
    bytes[0..8].copy_from_slice(&owner.to_le_bytes());
    bytes[8] = 1;
    bytes[0x20..0x28].copy_from_slice(&member.to_le_bytes());
    let regions = [(block_at, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![head(owner, owner, 0, 1), head(member, member, 0, 1)]);
    let walked = heaps(vec![block(block_at, 0x40, BlockState::Busy)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    let o = census
        .objects
        .iter()
        .find(|o| o.start == block_at + 0x20)
        .unwrap();
    assert_eq!(o.state, ObjectState::Embedded);
    assert_eq!(o.proofs, vec![ObjectProof::Embedded], "{o:?}");
    assert_eq!(o.tier, ObjectTier::Candidate);
    let at_start = census.objects.iter().find(|o| o.start == block_at).unwrap();
    assert!(at_start.proofs.contains(&ObjectProof::Heap));
}

/// Fix round G3, M1: one head seen twice at one start (a `cdOffset`
/// displacement the dump itself supplies makes two words of one head name
/// one start) is one head: not the class's two tables, not MI.
#[test]
fn one_head_seen_twice_is_one_head() {
    let vt = 0x10_0000u64;
    let block_at = 0x30_0000u64;
    let mut h = head(vt, vt, 0, 2);
    h.cd_offset = 4;
    let mut bytes = vec![0u8; 0x40];
    // A word at +0x8 (the displacement before it 0) and at +0x18 (the
    // displacement before it 0x10): both name the start +0x8.
    bytes[0x8..0x10].copy_from_slice(&vt.to_le_bytes());
    bytes[0x14..0x18].copy_from_slice(&0x10i32.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&vt.to_le_bytes());
    bytes[0x20] = 1;
    let regions = [(block_at, bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![h]);
    let mut b = block(block_at, 0x40, BlockState::Busy);
    b.user_address = Some(block_at + 8);
    let walked = heaps(vec![b]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    let o = census
        .objects
        .iter()
        .find(|o| o.start == block_at + 8)
        .unwrap();
    assert!(!o.proofs.contains(&ObjectProof::Mi), "{o:?}");
    assert_eq!(o.exactness, ClassExactness::AtLeast, "{o:?}");
    assert_ne!(o.tier, ObjectTier::Proven, "{o:?}");
}

/// Fix round G3, M6: lists handed in out of order are sorted in a copy, not
/// searched wrong: the census of unsorted heads and stores is the census of
/// sorted ones.
#[test]
fn a_prepared_out_of_order_is_sorted_not_searched_wrong() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
    let mut shuffled = l.prepared.clone();
    shuffled.heads.insert(0, head(0x7f_0000, 0x7f_0000, 0, 1));
    shuffled.stores.reverse();
    shuffled.functions.reverse();
    assert!(!in_order(&shuffled));
    let sorted = in_order_copy(&shuffled);
    assert!(in_order(&sorted));
    let census = run(&regions, &walked, &shuffled, &threads, &l.code);
    assert_eq!(life_at(&census, a), Some("in_construction"));
    assert_eq!(
        census,
        run(&regions, &walked, &sorted, &threads, &l.code),
        "the same census"
    );
}

/// Fix round G3, I5: a thread ID the thread list names twice is found, so
/// the census refuses it by name instead of pairing a context with the
/// wrong listing (and asking the loader once per duplicate).
#[test]
fn a_thread_listed_twice_is_found() {
    let listed = [
        (4, 0x1000),
        (9, 0x2000),
        (4, 0x3000),
        (7, 0x4000),
        (9, 0x5000),
    ];
    assert_eq!(
        super::dump::listed_twice(&listed),
        BTreeSet::from([4u32, 9])
    );
    assert!(super::dump::listed_twice(&[(1, 0), (2, 0)]).is_empty());
}

/// Fix round G3, I4: the executable sections of a module the census has no
/// types in are read from its headers as frame boundaries; its data
/// sections are not taken.
#[test]
fn a_module_without_types_gives_its_executable_sections_as_boundaries() {
    let base = 0x50_0000u64;
    let mut image = vec![0u8; 0x400];
    image[0] = b'M';
    image[1] = b'Z';
    image[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    image[0x80..0x84].copy_from_slice(b"PE\0\0");
    image[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    image[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    let table = 0x80 + 0x18 + 0xf0;
    let row = |name: &[u8], rva: u32, size: u32, chars: u32| -> [u8; 40] {
        let mut r = [0u8; 40];
        r[..name.len()].copy_from_slice(name);
        r[8..12].copy_from_slice(&size.to_le_bytes());
        r[12..16].copy_from_slice(&rva.to_le_bytes());
        r[36..40].copy_from_slice(&chars.to_le_bytes());
        r
    };
    image[table..table + 40].copy_from_slice(&row(b".text", 0x1000, 0x800, 0x6000_0020));
    image[table + 40..table + 80].copy_from_slice(&row(b".data", 0x2000, 0x100, 0xc000_0040));
    let memory = code_at(base, &image);
    let spans = prepare::boundary_spans(&[(base, 0x3000)], &memory);
    assert_eq!(
        spans,
        vec![ImageSpan::new(base + 0x1000, base + 0x1800, true, false)]
    );
}

/// Fix round G3, C2 on x86: a constructor that stores its vptr and parks in
/// a case behind a jump table, on a map of starts alone: no entry's flow and
/// no store's flow reaches the call, so the function cannot be named. It
/// used to pass, and the object read live (proven, with two vfptrs, on the
/// witness's x86 legs); it is an uncertain frame, and the object unknown.
#[test]
fn an_x86_frame_no_flow_reaches_is_uncertain_not_passed() {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    let mut b = vec![0xccu8; 0x40];
    // 0: mov dword [ecx], vt; 6: jmp dword [eax*4+0x200030]; ...;
    // 0x20: call +0; 0x25: ret
    b[0..2].copy_from_slice(&[0xc7, 0x01]);
    b[2..6].copy_from_slice(&(vt as u32).to_le_bytes());
    b[6..9].copy_from_slice(&[0xff, 0x24, 0x85]);
    b[9..13].copy_from_slice(&((text + 0x30) as u32).to_le_bytes());
    b[0x20..0x25].copy_from_slice(&[0xe8, 0, 0, 0, 0]);
    b[0x25] = 0xc3;
    let code = code_at(text, &b);
    let prepared = Prepared {
        heads: vec![VftableHead::primary(vt, 4)],
        stores: vec![VptrStore::new(text, vt)],
        spans: vec![ImageSpan::new(text, text + 0x40, true, false)],
        functions: vec![FunctionSpan::new(text, None)],
        chain_heads: BTreeMap::from([(vt, vec![vt])]),
        seeded_classes: vec![vt],
        ..Prepared::default()
    };
    let a = 0x40_0000u64;
    let oa = object(vt);
    let s = 0x30_0000u64;
    let bytes = stack32(&[text + 0x25, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(5, 4, (s, s + 8)).with_context(s, vec![])];
    let census = run(&regions, &walked, &prepared, &threads, &code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live", "{o:?}");
    assert!(is_unknown(o), "{o:?}");
    let r = census
        .refusals
        .iter()
        .find(|r| r.code == CENSUS_LIFECYCLE_UNDECIDED)
        .unwrap();
    assert_eq!(r.subject, "thread 5 32-bit lifecycle");
}

// ---- Task K2 fix round G4 ----------------------------------------------

/// A heap draft of one head at `start`, for the tests that drive
/// [`LifeAnalysis::judge`] directly.
fn heap_draft(start: u64, vt: u64) -> Draft {
    Draft {
        width: 8,
        start,
        class_key: vt,
        seen_head: vt,
        head_vas: vec![vt],
        heads: vec![vt],
        vptr_at: vec![start],
        exactness: ClassExactness::Exact,
        state: ObjectState::Live,
        location: ObjectLocation::Heap,
        place: Place::Busy,
        bounded: false,
        proofs: vec![ObjectProof::Heap],
        user: Some(start),
        user_size: Some(0x20),
        conflict: false,
        legal: true,
        capped: false,
        withheld: false,
    }
}

/// Fix round G4, C-1 (the security review's cap defeat): `N` words of a
/// stack into code the census never read, below one real return address,
/// and `N` objects the frame above holds. Each object's test of the
/// uncertain boundaries is a range query on the sorted list, so the work is
/// `objects × log(uncertain)`, not `objects × uncertain` (`2^17 × 2^17` per
/// thread before, with nothing charged).
#[test]
fn the_uncertain_boundaries_are_a_range_query_per_object() {
    const N: u64 = 4096;
    let mut l = lifecycle();
    let unread = 0x70_0000u64;
    l.prepared.unread_code = vec![(unread, unread + 0x10_0000)];
    let heap = 0x100_0000u64;
    let mut words: Vec<u64> = (0..N).map(|k| unread + 8 + k * 4).collect();
    words.push(l.ctor_ret);
    words.extend([0, 0, 0, 0, 0]);
    words.extend((0..N).map(|k| heap + k * 0x20));
    let s = 0x3000_0000u64;
    let bytes = stack(&words);
    let regions = [(s, bytes.as_slice())];
    let threads = [ThreadRoots::new(1, 8, (s, s + bytes.len() as u64)).with_context(s, vec![])];
    let (stacks, short, _) = read_stacks(&threads, &Mem { regions: &regions });
    let life = super::LifeAnalysis::new(
        &l.prepared,
        &stacks,
        short,
        &l.code,
        &HashSet::from([l.vt]),
        &crate::cancel::Checkpoint::never(),
    )
    .unwrap();
    assert_eq!(life.frames[0].uncertain.len() as u64, N);
    for k in 0..N {
        let d = heap_draft(heap + k * 0x20, l.vt);
        assert!(matches!(life.judge(&d, &stacks), Judged::Construction));
    }
    let per_object = life.probes.get() / N;
    assert!(
        per_object <= 4 * (64 - N.leading_zeros() as u64) + 8,
        "{per_object} probes of the uncertain list per object"
    );
}

/// Fix round G5, ruling R1: `Live` rests on a complete certificate. One
/// thread, its context read, its stack whole from its stack pointer to its
/// base, its instruction pointer in analysed code that stores no held head:
/// the object no frame decides is `Live` with a complete basis. Each reason
/// the caller gives about the threads (no thread list, a world not read, a
/// thread the ThreadInfoList names and the ThreadList lacks) fails it, and
/// the object is `Unknown` with that reason, its identity unchanged.
#[test]
fn live_rests_on_a_complete_certificate() {
    let l = lifecycle();
    let other_code = 0x50_0000u64;
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[0x1234]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let mut prepared = l.prepared.clone();
    prepared
        .spans
        .push(ImageSpan::new(other_code, other_code + 0x1000, true, false));
    let t = [ThreadRoots::new(4, 8, (s, s + 8))
        .with_context(s, vec![0; 16])
        .with_ip(other_code + 0x10)];
    let census = run(&regions, &walked, &prepared, &t, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(
        o.lifecycle,
        Some(Lifecycle {
            state: LifecycleState::Live,
            basis: LifecycleBasis::Complete
        })
    );
    let proven_tier = o.tier;
    for reason in [
        LifecycleReason::NoThreads,
        LifecycleReason::WorldNotRead,
        LifecycleReason::ThreadMissing,
        LifecycleReason::DuplicateThread,
        LifecycleReason::ModuleSetIncomplete,
    ] {
        let reasons = [(None, reason)];
        let input = CensusInput::new(&regions, &walked, &prepared, &t, &l.code)
            .with_world_reasons(&reasons);
        let census = super::census(&input);
        let o = census.objects.iter().find(|o| o.start == a).unwrap();
        assert_eq!(
            o.lifecycle,
            Some(Lifecycle {
                state: LifecycleState::Unknown,
                basis: LifecycleBasis::Incomplete(vec![reason])
            }),
            "{reason:?}"
        );
        assert_eq!(o.state.name(), "live", "identity unchanged");
        let _ = proven_tier;
        assert!(
            census
                .refusals
                .iter()
                .any(|r| r.subject == "64-bit lifecycle certificate"),
            "{:?}",
            census.refusals
        );
    }
    // A world reason for the other width leaves this one complete.
    let reasons = [(Some(4), LifecycleReason::WorldNotRead)];
    let input =
        CensusInput::new(&regions, &walked, &prepared, &t, &l.code).with_world_reasons(&reasons);
    assert_eq!(life_at(&super::census(&input), a), Some("live"));
}

/// Fix round G4, I-2 (c): the instruction pointer is the innermost frame.
/// A thread inside the constructor itself (not parked in a call it makes)
/// holding the object in its own frame is not judged mid-function: unknown,
/// never `live`; with the pointer elsewhere the object is live.
#[test]
fn a_thread_inside_a_constructor_leaves_its_object_unknown() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let inside = [ThreadRoots::new(4, 8, (s, s + 8))
        .with_context(s, vec![])
        .with_ip(l.ctor_ret - 2)];
    let census = run(&regions, &walked, &l.prepared, &inside, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state.name(), "live");
    assert!(is_unknown(o), "{o:?}");
    let r = census
        .refusals
        .iter()
        .find(|r| r.code == CENSUS_LIFECYCLE_UNDECIDED)
        .unwrap();
    assert!(r.message.contains("inside a function"), "{}", r.message);
    // Class-wide since fix round G5: whatever holds it.
    assert_eq!(census.undecided, vec![(None, a)]);
    let basis = |census: &Census| {
        census
            .objects
            .iter()
            .find(|o| o.start == a)
            .and_then(|o| o.lifecycle.clone())
            .map(|l| l.basis)
    };
    assert_eq!(
        basis(&census),
        Some(LifecycleBasis::Incomplete(vec![LifecycleReason::Running]))
    );
    // The instruction pointer outside every section: not running, but not
    // in code the census read either, so the certificate fails.
    let outside = [ThreadRoots::new(4, 8, (s, s + 8))
        .with_context(s, vec![])
        .with_ip(0x7700_0000)];
    let census = run(&regions, &walked, &l.prepared, &outside, &l.code);
    assert_eq!(
        basis(&census),
        Some(LifecycleBasis::Incomplete(vec![LifecycleReason::IpNotRead]))
    );
}

/// Fix round G4, I-2 (d): a boundary module's section that overlaps an
/// analysed module's (a forged record over a real `.text`) is dropped; one
/// beside it is kept.
#[test]
fn a_boundary_span_over_an_analysed_section_is_dropped() {
    let text = ImageSpan::new(0x40_1000, 0x40_8000, true, false);
    let data = ImageSpan::new(0x40_8000, 0x40_9000, false, true);
    let forged = ImageSpan::new(0x40_4000, 0x40_5000, true, false);
    let straddling = ImageSpan::new(0x40_0000, 0x40_1001, true, false);
    let beside = ImageSpan::new(0x40_9000, 0x40_a000, true, false);
    let kept = prepare::drop_overlapping(vec![forged, straddling, beside], &[data, text]);
    assert_eq!(kept, vec![beside]);
}

// ---- Task K2 fix round G5: the verifier's probes, as RED tests ------------

/// Whether the census claims the object is not mid-lifecycle: `live` with
/// no lifecycle doubt.
fn claims_live(census: &Census, a: u64) -> bool {
    life_at(census, a) == Some("live")
}

/// The reasons the object's lifecycle was not assessed.
fn reasons_at(census: &Census, a: u64) -> Vec<LifecycleReason> {
    match census
        .objects
        .iter()
        .find(|o| o.start == a)
        .and_then(|o| o.lifecycle.clone())
        .map(|l| l.basis)
    {
        Some(LifecycleBasis::Incomplete(reasons)) => reasons,
        _ => Vec::new(),
    }
}

/// G5 (a): a thread running inside the constructor, `this` only in `rcx`.
#[test]
fn g5_a_running_constructor_with_this_in_a_volatile_register() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[0x1234]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let mut regs = vec![0u64; 16];
    regs[1] = a;
    let t = [ThreadRoots::new(4, 8, (s, s + 8))
        .with_context(s, regs)
        .with_ip(l.ctor_ret - 2)];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    assert!(!claims_live(&census, a));
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::Running),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// G5 (b): a thread with no context; its stack does not hold the object.
#[test]
fn g5_b_a_thread_without_context() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[0x1234, 0x5678]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [ThreadRoots::new(4, 8, (s, s + 16))];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    assert!(!claims_live(&census, a));
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::NoContext),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// G5 (c): no thread at all (no ThreadList stream).
#[test]
fn g5_c_no_threads() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let regions = [(a, oa.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let census = run(&regions, &walked, &l.prepared, &[], &l.code);
    assert!(!claims_live(&census, a));
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::NoThreads),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// G5 (d): the stack's inner words are not captured; the object is held
/// above the gap.
#[test]
fn g5_d_a_gap_in_a_bounded_stack() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[a]);
    let regions = [(a, oa.as_slice()), (s + 0x10, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [ThreadRoots::new(4, 8, (s, s + 0x18))
        .with_context(s, vec![0; 16])
        .with_ip(0x7700_0000)];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    assert!(!claims_live(&census, a));
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::StackGap),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// G5 (e): the instruction pointer in code the census never read, `this`
/// on the stack.
#[test]
fn g5_e_ip_in_unread_code() {
    let mut l = lifecycle();
    let unread = 0x70_0000u64;
    l.prepared.unread_code = vec![(unread, unread + 0x1000)];
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[a, 0x1234]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [ThreadRoots::new(4, 8, (s, s + 16))
        .with_context(s, vec![0; 16])
        .with_ip(unread + 0x10)];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    assert!(!claims_live(&census, a));
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::IpNotRead),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// G5 (b): one thread ID listed twice: its two listings carry no context.
#[test]
fn g5_b_a_duplicated_thread_id() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let (s1, s2) = (0x30_0000u64, 0x31_0000u64);
    let w1 = stack(&[0x1234]);
    let w2 = stack(&[0x5678]);
    let regions = [(a, oa.as_slice()), (s1, w1.as_slice()), (s2, w2.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [
        ThreadRoots::new(4, 8, (s1, s1 + 8))
            .with_context(s1, vec![0; 16])
            .with_ip(0x7700_0000),
        ThreadRoots::new(4, 8, (s2, s2 + 8))
            .with_context(s2, vec![0; 16])
            .with_ip(0x7700_0000),
    ];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    assert!(!claims_live(&census, a));
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::DuplicateThread),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// Fix round G5 (the I-1 cost): the return addresses into one function, on
/// any number of stacks, share one data flow of it — the first pass gathers
/// every call they follow, the second reads the flow once with all of them.
#[test]
fn one_flow_per_entry_whatever_the_return_addresses() {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    // lea rax,[vt]; mov [rcx],rax; then 8 calls; ret
    let mut b = lea_rax(text, vt).to_vec();
    b.extend([0x48, 0x89, 0x01]);
    for _ in 0..8 {
        b.extend([0xe8, 0, 0, 0, 0]);
    }
    b.push(0xc3);
    let code = code_at(text, &b);
    let prepared = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        stores: vec![VptrStore::new(text, vt)],
        spans: vec![ImageSpan::new(text, text + 0x1000, true, false)],
        functions: vec![FunctionSpan::new(text, Some(text + 0x1000))],
        chain_heads: BTreeMap::from([(vt, vec![vt])]),
        seeded_classes: vec![vt],
        ..Prepared::default()
    };
    let heap = 0x100_0000u64;
    let mut stacks_bytes = Vec::new();
    for k in 0..8u64 {
        stacks_bytes.push(stack(&[text + 15 + 5 * k, heap + 0x20 * k]));
    }
    let regions: Vec<(u64, &[u8])> = stacks_bytes
        .iter()
        .enumerate()
        .map(|(k, b)| (0x3000_0000 + 0x1000 * k as u64, b.as_slice()))
        .collect();
    let threads: Vec<ThreadRoots> = (0..8u64)
        .map(|k| {
            let s = 0x3000_0000 + 0x1000 * k;
            ThreadRoots::new(10 + k as u32, 8, (s, s + 16)).with_context(s, vec![])
        })
        .collect();
    let (stacks, short, _) = read_stacks(&threads, &Mem { regions: &regions });
    let life = super::LifeAnalysis::new(
        &prepared,
        &stacks,
        short,
        &code,
        &HashSet::from([vt]),
        &crate::cancel::Checkpoint::never(),
    )
    .unwrap();
    assert_eq!(life.fact_flows, 1, "one flow for the one entry");
    for k in 0..8u64 {
        let d = heap_draft(heap + 0x20 * k, vt);
        assert!(matches!(life.judge(&d, &stacks), Judged::Construction));
    }
}

/// Fix round G5, the dllimport hypothesis: a module with no vftable of its
/// own whose code stores an imported head (`mov rax,[__imp_??_7…]; mov
/// [rcx],rax` — a dllimport class's constructor inlined there). Its frames
/// are boundaries that store nothing the census knows, so a frame parked
/// there decides nothing: the object read `live`. Its code counted as unread
/// (what `dump.rs` does for a module whose IAT holds a known head), the frame
/// is an uncertain boundary and `live` is not claimed.
#[test]
fn a_frame_in_a_module_importing_a_head_does_not_leave_the_object_live() {
    let l = lifecycle();
    let bnd = 0x60_0000u64;
    let iat = bnd + 0x800;
    // mov rax,[rip+iat]; mov [rcx],rax; mov rbx,rcx; nop; call rel32 at +0x10
    let mut bytes = vec![0x90u8; 0x100];
    let disp = (iat as i64 - (bnd as i64 + 7)) as i32;
    bytes[..3].copy_from_slice(&[0x48, 0x8b, 0x05]);
    bytes[3..7].copy_from_slice(&disp.to_le_bytes());
    bytes[7..10].copy_from_slice(&[0x48, 0x89, 0x01]);
    bytes[10..13].copy_from_slice(&[0x48, 0x89, 0xcb]);
    bytes[0x10] = 0xe8;
    bytes[0x11..0x15].copy_from_slice(&0u32.to_le_bytes());
    let mut code = l.code;
    code.map(bnd, 0x1000, Permission::ALL).unwrap();
    code.write(bnd, &bytes).unwrap();
    code.write(iat, &l.vt.to_le_bytes()).unwrap();
    let quiet = 0x7f00_0000u64;
    let mut prepared = l.prepared.clone();
    prepared
        .spans
        .push(ImageSpan::new(bnd, bnd + 0x100, true, false));
    prepared
        .spans
        .push(ImageSpan::new(quiet, quiet + 0x1000, true, false));
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    // The constructor inlined in the boundary module, parked in its call.
    let words = stack(&[bnd + 0x15, a]);
    let regions = [(a, oa.as_slice()), (s, words.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [ThreadRoots::new(4, 8, (s, s + 16))
        .with_context(s, vec![0; 16])
        .with_ip(quiet + 0x10)];
    let census = run(&regions, &walked, &prepared, &t, &code);
    assert!(
        claims_live(&census, a),
        "the hypothesis: without the import read, the boundary frame passes: {:?}",
        life_at(&census, a)
    );
    prepared.unread_code = vec![(bnd, bnd + 0x1000)];
    let census = run(&regions, &walked, &prepared, &t, &code);
    assert!(!claims_live(&census, a), "{:?}", life_at(&census, a));
}

/// A minimal PE32+ header at `base` whose import directory and IAT (one
/// 16-byte table at RVA 0x200) are given.
fn pe_with_iat(base: u64, iat: Option<[u64; 2]>, imports: bool) -> OwnedMemory {
    let mut img = vec![0u8; 0x1000];
    img[0] = b'M';
    img[1] = b'Z';
    img[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    img[0x40..0x44].copy_from_slice(b"PE\0\0");
    let opt = 0x58usize;
    img[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let dir = |k: usize| opt + 112 + 8 * k;
    if imports {
        img[dir(1)..dir(1) + 4].copy_from_slice(&0x300u32.to_le_bytes());
        img[dir(1) + 4..dir(1) + 8].copy_from_slice(&0x28u32.to_le_bytes());
    }
    if let Some(slots) = iat {
        img[dir(12)..dir(12) + 4].copy_from_slice(&0x200u32.to_le_bytes());
        img[dir(12) + 4..dir(12) + 8].copy_from_slice(&16u32.to_le_bytes());
        img[0x200..0x208].copy_from_slice(&slots[0].to_le_bytes());
        img[0x208..0x210].copy_from_slice(&slots[1].to_le_bytes());
    }
    code_at(base, &img)
}

/// What decides the case above in a dump: the module's IAT is read, and a
/// slot holding a known head (or anything not established) counts it.
#[test]
fn a_module_imports_a_head_only_when_its_iat_says_so() {
    let base = 0x60_0000u64;
    let heads = HashSet::from([(8u8, 0x10_0000u64)]);
    let ask = |m: &OwnedMemory, left: &mut u64| {
        super::prepare::imports_a_head(base, 0x1000, m, &heads, left)
    };
    let mut left = 100;
    let m = pe_with_iat(base, Some([0x10_0000, 0]), true);
    assert_eq!(ask(&m, &mut left), Some(true));
    let m = pe_with_iat(base, Some([0x7ff0_0000_1000, 0]), true);
    assert_eq!(ask(&m, &mut left), Some(false));
    assert_eq!(left, 100 - 4, "a step per slot read");
    // No imports at all: established.
    let m = pe_with_iat(base, None, false);
    assert_eq!(ask(&m, &mut left), Some(false));
    // Imports with no IAT, no header, a budget spent: not established.
    let m = pe_with_iat(base, None, true);
    assert_eq!(ask(&m, &mut left), None);
    assert_eq!(ask(&OwnedMemory::new(), &mut left), None);
    let m = pe_with_iat(base, Some([0x7ff0_0000_1000, 0]), true);
    let mut one = 1;
    assert_eq!(ask(&m, &mut one), None);
}

/// Fix round G5, R2: a lifecycle left open makes the class "at least" only
/// where the object holds a vftable some known class has as a base's — a
/// part-built object of that class holds it. A leaf class's vptr names its
/// class, and an open lifecycle no longer costs its identity the tier.
#[test]
fn a_left_open_lifecycle_makes_only_a_base_class_at_least() {
    let (base, derived) = (0x10_0000u64, 0x10_1000u64);
    let a = 0x40_0000u64;
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let at = |held: u64, chains: BTreeMap<u64, Vec<u64>>| {
        let prepared = Prepared {
            chain_heads: chains,
            ..Prepared::from_heads(vec![head(base, base, 0, 1), head(derived, derived, 0, 1)])
        };
        let oa = object(held);
        let census = run(
            &[(a, oa.as_slice())],
            &walked,
            &prepared,
            &[],
            &OwnedMemory::new(),
        );
        let o = census
            .objects
            .iter()
            .find(|o| o.start == a)
            .unwrap()
            .clone();
        assert!(is_unknown(&o), "no thread: nothing certified: {o:?}");
        o.exactness.name()
    };
    let chains = BTreeMap::from([(base, vec![base]), (derived, vec![base, derived])]);
    assert_eq!(
        at(base, chains.clone()),
        "at_least",
        "Base: a Derived part-built"
    );
    assert_eq!(
        at(derived, chains),
        "exact",
        "Derived: no class derives from it"
    );
    // No hierarchy known for the class: it may be a base (fail closed).
    assert_eq!(
        at(derived, BTreeMap::from([(base, vec![base])])),
        "at_least"
    );
}

/// Fix round G5b, the `TypesClosed` condition: the leaf rule names a leaf
/// class exact under an open lifecycle only when the type recovery is proven
/// complete. A module the ceiling cut (or any code the census did not read)
/// may hold a class derived from it: then the class is `at_least`.
#[test]
fn an_open_type_recovery_keeps_a_leaf_class_at_least() {
    let (base, derived) = (0x10_0000u64, 0x10_1000u64);
    let a = 0x40_0000u64;
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let chains = BTreeMap::from([(base, vec![base]), (derived, vec![base, derived])]);
    let at = |unread: Vec<(u64, u64)>, open: &[TypesReason]| {
        let prepared = Prepared {
            chain_heads: chains.clone(),
            unread_code: unread,
            ..Prepared::from_heads(vec![head(base, base, 0, 1), head(derived, derived, 0, 1)])
        };
        let oa = object(derived);
        let regions = [(a, oa.as_slice())];
        let mem = OwnedMemory::new();
        let census = super::census(
            &CensusInput::new(&regions, &walked, &prepared, &[], &mem).with_types_open(open),
        );
        let o = census
            .objects
            .iter()
            .find(|o| o.start == a)
            .unwrap()
            .clone();
        assert!(is_unknown(&o), "{o:?}");
        (o.exactness.name(), census.types_open)
    };
    assert_eq!(
        at(vec![], &[]),
        ("exact", vec![]),
        "closed: the leaf rule holds"
    );
    // A ceiling-cut module: its range is unread code, and the caller says so.
    let cut = vec![(0x7000_0000, 0x7010_0000)];
    assert_eq!(
        at(cut.clone(), &[TypesReason::ModulesCut]),
        (
            "at_least",
            vec![TypesReason::ModulesCut, TypesReason::CodeUnread]
        )
    );
    // Unread code alone opens it; a refused or partial module alone too.
    assert_eq!(at(cut, &[]).0, "at_least");
    assert_eq!(at(vec![], &[TypesReason::TypesRefused]).0, "at_least");
    assert_eq!(at(vec![], &[TypesReason::TypesPartial]).0, "at_least");
    assert_eq!(at(vec![], &[TypesReason::ImportsHead]).0, "at_least");
}

/// Fix round G5b: the end of the stack's reservation is the top of the
/// contiguous rows sharing the allocation base of the row that holds the
/// stack pointer — and is not believed where the writer recorded each row as
/// its own allocation.
#[test]
fn the_reservation_end_is_read_from_the_rows_that_share_an_allocation() {
    use super::dump::Reservations;
    // reserve 0x1000..0x5000, guard 0x5000..0x6000, committed 0x6000..0x9000
    // (allocation 0x1000), then another allocation at 0x9000.
    let rows = [
        (0x1000, 0x5000, 0x1000),
        (0x5000, 0x6000, 0x1000),
        (0x6000, 0x9000, 0x1000),
        (0x9000, 0xa000, 0x9000),
    ];
    let reservations = Reservations::of(&rows);
    assert_eq!(reservations.end_at(0x7ff0), Some(0x9000));
    // The middle row's chain continues to the same top. A break in the
    // continuation (`==` flipped, or `index + 1` turned into a product)
    // stops that row at its own end.
    assert_eq!(reservations.end_at(0x5100), Some(0x9000));
    // One byte past a row is not inside it. `sp >= end || allocation >= base`
    // turned into `&&` would keep that address and answer the chain top.
    let gap = [(0x1000u64, 0x2000, 0x1000), (0x6000, 0x9000, 0x1000)];
    assert_eq!(Reservations::of(&gap).end_at(0x9000), None);
    // A row whose allocation base sits above the row is not a reservation.
    // The second `||` turned into `&&` would accept it.
    let above = [(0x6000u64, 0x7000, 0x8000), (0x8000, 0x9000, 0x8000)];
    assert_eq!(Reservations::of(&above).end_at(0x6500), None);
    assert_eq!(reservations.end_at(0x9800), None, "a row that names itself");
    assert_eq!(reservations.end_at(0xb000), None, "no row holds it");
    // AllocationBase = BaseAddress on every row (task MODSRC's writers).
    let own = [(0x1000, 0x5000, 0x1000), (0x6000, 0x9000, 0x6000)];
    assert_eq!(Reservations::of(&own).end_at(0x7000), None);
    // An allocation base no row starts at.
    let orphan = [(0x6000, 0x9000, 0x1000)];
    assert_eq!(Reservations::of(&orphan).end_at(0x7000), None);
}

/// S8: the allocation-start set is one pass over the rows, and each later
/// reservation lookup does not scan them again: every probe of its two binary
/// searches is counted, at most `2 * (log2(rows) + 1)` per lookup, where a
/// scan would be one per row. The record index is one pass over the members
/// plus one lookup per stream entry.
#[test]
fn the_reservation_and_the_record_index_are_linear() {
    use super::dump::Reservations;
    let rows: Vec<(u64, u64, u64)> = (0..400)
        .map(|i| {
            let base = 0x1000 + i * 0x1000;
            (base, base + 0x1000, 0x1000)
        })
        .collect();
    let reservations = Reservations::of(&rows);
    // Two passes over the rows while building, then none per lookup.
    assert_eq!(reservations.steps(), 800);
    assert_eq!(reservations.lookups(), 0);
    for i in 0..400 {
        let _ = reservations.end_at(0x1000 + i * 0x1000 + 0x10);
    }
    assert_eq!(reservations.steps(), 800, "a lookup does not rebuild");
    // floor(log2(400)) + 1 = 9 halvings and the last probe: at most 10 per
    // search, two searches a lookup.
    let ceiling = 400 * 2 * 10;
    assert!(
        (400..=ceiling).contains(&reservations.lookups()),
        "{} probes for 400 lookups over 400 rows; a scan per lookup is 160000",
        reservations.lookups()
    );
}

/// S10: `unread_scanned` and `section_rows`. A two-page section whose bytes
/// read but whose stretch says absent is named with `0x2000`. A held stretch
/// is not absent. A header that is not a PE, and a PE shorter than its COFF
/// header, name nothing.
#[test]
fn an_absent_stretch_is_named_and_a_held_one_is_not() {
    use remu64::error::EmulatorError;
    use remu64::memory::{MemoryRegionMut, MemoryRegionRef, Stretch};
    const BASE: u64 = 0x10_0000;
    fn headers() -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        let sec = 0x188;
        b[sec..sec + 5].copy_from_slice(b".text");
        b[sec + 8..sec + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b
    }
    enum StretchMode {
        Absent,
        Held,
        Unknown,
    }
    struct Mem {
        bytes: Vec<u8>,
        mode: StretchMode,
    }
    impl MemoryTrait for Mem {
        fn find_region(&self, _: u64) -> Option<MemoryRegionRef<'_>> {
            None
        }
        fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
            None
        }
        fn permissions(&self, addr: u64) -> remu64::error::Result<Permission> {
            Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: remu64::AccessKind::Read,
            })
        }
        fn map(&mut self, _: u64, _: usize, _: Permission) -> remu64::error::Result<()> {
            Ok(())
        }
        fn unmap(&mut self, _: u64, _: usize) -> remu64::error::Result<()> {
            Ok(())
        }
        fn protect(&mut self, _: u64, _: usize, _: Permission) -> remu64::error::Result<()> {
            Ok(())
        }
        fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::error::Result<()> {
            let start = addr.saturating_sub(BASE) as usize;
            if start < self.bytes.len() {
                let n = buf.len().min(self.bytes.len() - start);
                buf[..n].copy_from_slice(&self.bytes[start..start + n]);
                if n == buf.len() {
                    return Ok(());
                }
            }
            // Absent: the bytes read, so only `Stretch::Absent` can count
            // them. Held: a read fails, so only the held arm keeps them out
            // of the absent total. The fallback counts a failed read.
            if matches!(self.mode, StretchMode::Absent) {
                buf.fill(0);
                return Ok(());
            }
            Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: buf.len(),
                kind: remu64::AccessKind::Read,
            })
        }
        fn stretch_at(&self, addr: u64) -> Stretch {
            if matches!(self.mode, StretchMode::Unknown) {
                return Stretch::Unknown;
            }
            if (BASE + 0x1000..BASE + 0x3000).contains(&addr) {
                let end = (addr & !0xfff) + 0x1000;
                return if matches!(self.mode, StretchMode::Absent) {
                    Stretch::Absent { end }
                } else {
                    Stretch::Held { end }
                };
            }
            Stretch::Unknown
        }
    }
    let absent = Mem {
        bytes: headers(),
        mode: StretchMode::Absent,
    };
    assert_eq!(
        super::dump::unread_scanned(&absent, BASE, &[".text".into()]),
        ["`.text` (0x2000 of 0x2000 bytes)".to_string()]
    );
    let held = Mem {
        bytes: headers(),
        mode: StretchMode::Held,
    };
    assert!(
        super::dump::unread_scanned(&held, BASE, &[".text".into()]).is_empty(),
        "a held stretch is mapped"
    );
    // The fallback arm, `Stretch::Unknown`: a failed read of each page is
    // `0x1000` bytes. The page arithmetic (`/`, `+`, `-`, `+=`) is what
    // makes that total.
    let unknown = Mem {
        bytes: headers(),
        mode: StretchMode::Unknown,
    };
    assert_eq!(
        super::dump::unread_scanned(&unknown, BASE, &[".text".into()]),
        ["`.text` (0x2000 of 0x2000 bytes)".to_string()]
    );
    let mut short = headers();
    short.truncate(8);
    short[0] = b'M';
    short[1] = b'Z';
    let short_pe = Mem {
        bytes: short,
        mode: StretchMode::Absent,
    };
    assert!(super::dump::unread_scanned(&short_pe, BASE, &[".text".into()]).is_empty());
    let mut bad = headers();
    bad[0x80] = b'X';
    let bad_sig = Mem {
        bytes: bad,
        mode: StretchMode::Absent,
    };
    assert!(super::dump::unread_scanned(&bad_sig, BASE, &[".text".into()]).is_empty());
}

/// Fix round G5b: the TEB's StackBase is certified only when an independent
/// source agrees, the scan bound is the highest any source gives, and each
/// disagreement is its own reason.
#[test]
fn a_stack_base_is_certified_only_by_an_agreeing_independent_source() {
    use super::dump::stack_base_verdict;
    let v = stack_base_verdict(0x9000, Some(0x9000), Some(0x9000));
    assert_eq!(
        (v.scan_to, v.how, v.reasons.len()),
        (0x9000, "reservation", 0)
    );
    // S9, witness corpus 2026-10-06: the thread list's stack descriptor equals
    // the TEB's StackBase on 784/784 threads, so a descriptor that repeats the
    // TEB is no second witness. With no agreeing reservation that is one
    // source and the certificate is incomplete, whether or not the dump has a
    // memory-info list (one with no row for this stack is no witness either):
    // the verdict no longer asks whether there is one.
    let v = stack_base_verdict(0x9000, None, Some(0x9000));
    assert_eq!(
        (v.scan_to, v.how, v.reasons),
        (
            0x9000,
            "stack_base_single_source",
            vec![LifecycleReason::StackBaseSingleSource]
        )
    );
    let v = stack_base_verdict(0x9000, None, None);
    assert_eq!(
        (v.how, v.reasons),
        ("unproven", vec![LifecycleReason::StackBaseUnproven])
    );
    // Lowered: the scan goes to the higher base, nothing certified.
    let v = stack_base_verdict(0x8000, Some(0x9000), Some(0x9000));
    assert_eq!(v.scan_to, 0x9000);
    assert_eq!(
        v.reasons,
        vec![
            LifecycleReason::StackBaseDisagreesReservation,
            LifecycleReason::StackBaseDisagreesDescriptor
        ]
    );
    assert_eq!(
        v.deltas,
        vec!["reservation_delta=+0x1000", "descriptor_delta=+0x1000"]
    );
    // Raised into a neighbour: the scan reads it (more words), nothing certified.
    let v = stack_base_verdict(0xa000, None, Some(0x9000));
    assert_eq!((v.scan_to, v.how), (0xa000, "disagrees"));
    assert_eq!(v.deltas, vec!["descriptor_delta=-0x1000"]);
}

/// Fix round G5b, the downward forge: a TEB StackBase lowered above the
/// stack pointer hides the frame of the constructor the thread is parked
/// in. Read to the TEB's base alone (what G5 did) the object is `live` on
/// a complete basis; read to the highest base the sources give, the hidden
/// frame is found and decides the object, on an incomplete basis.
#[test]
fn a_lowered_stack_base_cannot_hide_a_constructor_frame() {
    let l = lifecycle();
    let quiet = 0x7f00_0000u64;
    let mut prepared = l.prepared.clone();
    prepared
        .spans
        .push(ImageSpan::new(quiet, quiet + 0x1000, true, false));
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    // [s] a quiet word, [s+8] the constructor's return address, [s+0x10] the
    // object: the real StackBase is s+0x18; the TEB says s+8.
    let words = stack(&[0x1234, l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, words.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let (teb, descriptor) = (s + 8, s + 0x18);
    let thread = |high: u64| {
        [ThreadRoots::new(4, 8, (s, high))
            .with_context(s, vec![0; 16])
            .with_ip(quiet + 0x10)]
    };
    // G5: the TEB's base, nothing else asked.
    let g5 = run(&regions, &walked, &prepared, &thread(teb), &l.code);
    assert_eq!(life_at(&g5, a), Some("live"));
    assert!(claims_live(&g5, a), "the hole: live on a complete basis");
    // G5b: the verdict's bound and reasons.
    let v = super::dump::stack_base_verdict(teb, None, Some(descriptor));
    let reasons: Vec<(Option<u8>, LifecycleReason)> =
        v.reasons.iter().map(|&r| (Some(8), r)).collect();
    let t = thread(v.scan_to);
    let census = super::census(
        &CensusInput::new(&regions, &walked, &prepared, &t, &l.code).with_world_reasons(&reasons),
    );
    assert_eq!(
        life_at(&census, a),
        Some("in_construction"),
        "the wider scan found the frame"
    );
    assert!(!claims_live(&census, a));
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::StackBaseDisagreesDescriptor),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// K2 mutation sweep: `in_order` is the fast path's gate — a list it calls
/// sorted is searched as is. Each list out of order, or (where `prepare`
/// drops duplicates) holding one twice, must fail it on its own, with every
/// other list in order; a sorted, duplicate-free `Prepared` passes.
#[test]
fn in_order_refuses_each_list_out_of_order_or_twice() {
    let base = Prepared {
        heads: vec![head(0x10, 0x10, 0, 1), head(0x20, 0x20, 0, 1)],
        stores: vec![VptrStore::new(0x100, 0x10), VptrStore::new(0x200, 0x20)],
        spans: vec![
            ImageSpan::new(0x100, 0x200, true, false),
            ImageSpan::new(0x300, 0x400, true, false),
        ],
        functions: vec![
            FunctionSpan::new(0x100, Some(0x180)),
            FunctionSpan::new(0x300, Some(0x380)),
        ],
        destructors: vec![0x100, 0x300],
        deleting: vec![0x100, 0x300],
        seeded_classes: vec![0x10, 0x20],
        vector_deleting_classes: vec![0x10, 0x20],
        unread_code: vec![(0x500, 0x600), (0x700, 0x800)],
        chain_heads: BTreeMap::from([(0x10, vec![0x10, 0x20])]),
        destructor_classes: BTreeMap::from([(0x100, vec![0x10, 0x20])]),
        ..Prepared::default()
    };
    assert!(in_order(&base));
    type Spoil = Box<dyn Fn(&mut Prepared)>;
    let cases: Vec<(&str, Spoil)> = vec![
        ("heads reversed", Box::new(|p| p.heads.reverse())),
        (
            "a head twice",
            Box::new(|p| p.heads[1] = p.heads[0].clone()),
        ),
        ("stores reversed", Box::new(|p| p.stores.reverse())),
        ("a store twice", Box::new(|p| p.stores[1] = p.stores[0])),
        ("spans reversed", Box::new(|p| p.spans.reverse())),
        ("functions reversed", Box::new(|p| p.functions.reverse())),
        (
            "a function twice",
            Box::new(|p| p.functions[1] = p.functions[0]),
        ),
        (
            "destructors reversed",
            Box::new(|p| p.destructors.reverse()),
        ),
        (
            "a destructor twice",
            Box::new(|p| p.destructors[1] = p.destructors[0]),
        ),
        ("deleting reversed", Box::new(|p| p.deleting.reverse())),
        ("seeded reversed", Box::new(|p| p.seeded_classes.reverse())),
        (
            "vector deleting reversed",
            Box::new(|p| p.vector_deleting_classes.reverse()),
        ),
        (
            "unread code reversed",
            Box::new(|p| p.unread_code.reverse()),
        ),
        (
            "a chain reversed",
            Box::new(|p| p.chain_heads.get_mut(&0x10).unwrap().reverse()),
        ),
        (
            "a destructor's classes reversed",
            Box::new(|p| p.destructor_classes.get_mut(&0x100).unwrap().reverse()),
        ),
    ];
    for (what, spoil) in cases {
        let mut p = base.clone();
        spoil(&mut p);
        assert!(!in_order(&p), "{what}: called in order");
        assert!(
            in_order(&in_order_copy(&p)),
            "{what}: the copy is not in order"
        );
    }
}

// The closing tests of the K2 mutation sweep. `#[cfg(test)]` here is
// redundant (this module is a test module) but names the file test-only
// for the xtask reservation guard, which reads the declaration.
#[cfg(test)]
mod mutants;

#[cfg(test)]
mod dump_wiring;

#[cfg(test)]
mod object_at;

/// The census's records over a module set (the integration of task MODSRC):
/// the stream's modules first, in the stream's order and with the stream's
/// paths — so a dump whose stream holds every image is ranked exactly as
/// before — then every other member by base, labelled by its name or, when no
/// source names it, its base. One record per member: a stream entry the set
/// does not hold as `Listed` at that extent adds nothing. The swept header is
/// decided (an executable row names it), so it is a record labelled by its
/// base (`SetModule::label`); an undecided one is unread
/// (`an_undecided_member_is_unread_and_provenance_outranks_evidence`).
#[test]
fn the_census_records_keep_the_streams_order_then_add_the_sets_other_images() {
    use crate::minidump_modules::{
        HeaderVerdict, ModuleCapture, ModuleExtent, ModuleName, ModuleNameSource, ModuleProvenance,
        ModuleSet, SetModule,
    };
    let member =
        |base: u64, size: u64, provenance: ModuleProvenance, name: Option<&str>| SetModule {
            base,
            size,
            header_verdict: match &provenance {
                ModuleProvenance::HeaderSweep { .. } => HeaderVerdict::Executable,
                _ => HeaderVerdict::Undecided,
            },
            provenance,
            name: name.map(|text| ModuleName {
                text: text.to_string(),
                source: ModuleNameSource::ModuleList,
            }),
            other_names: Vec::new(),
            extent: ModuleExtent {
                claimed: size,
                header: None,
                allocation: None,
                typed: None,
            },
            bytes: ModuleCapture {
                captured: 0,
                header: false,
            },
        };
    let set = ModuleSet {
        modules: vec![
            member(
                0x1000_0000,
                0x1000,
                ModuleProvenance::HeaderSweep {
                    section_count: 1,
                    layout: crate::minidump_modules::HeaderLayout::Mapped,
                },
                None,
            ),
            member(0x2000_0000, 0x2000, ModuleProvenance::Listed, Some("b.dll")),
            member(
                0x3000_0000,
                0x3000,
                ModuleProvenance::LoaderList {
                    which: crate::LdrList::InLoadOrder,
                },
                Some("c.dll"),
            ),
            member(0x4000_0000, 0x4000, ModuleProvenance::Listed, Some("a.dll")),
        ],
        ..ModuleSet::default()
    };
    let listed = vec![
        (r"C:\w\a.dll".to_string(), 0x4000_0000, 0x4000),
        (r"C:\w\b.dll".to_string(), 0x2000_0000, 0x2000),
        (r"C:\w\gone.dll".to_string(), 0x5000_0000, 0x1000),
    ];
    let selected = super::dump::set_records(&listed, &set);
    let got: Vec<(String, u64, u64, u8)> = selected
        .records
        .iter()
        .map(|member| (member.path.clone(), member.base, member.size, member.rank))
        .collect();
    assert_eq!(
        got,
        [
            (r"C:\w\a.dll".to_string(), 0x4000_0000, 0x4000, 3),
            (r"C:\w\b.dll".to_string(), 0x2000_0000, 0x2000, 3),
            ("0x10000000".to_string(), 0x1000_0000, 0x1000, 0),
            ("c.dll".to_string(), 0x3000_0000, 0x3000, 2),
        ]
    );
    assert!(selected.unread.is_empty(), "{:?}", selected.unread);
}

/// S7: a module set with a source it did not consult is incomplete. The
/// census then keeps types open and cannot say Live on a complete basis.
#[test]
fn an_unconsulted_module_source_opens_types_and_fails_the_certificate() {
    use crate::diagnostics::{MODULE_SET_LOADER_LISTS_UNREADABLE, Refusal};
    use crate::minidump_modules::ModuleSet;
    let mut set = ModuleSet::default();
    assert!(!super::dump::module_set_incomplete(&set));
    set.diagnostics.push(Refusal::degraded(
        "PEB.Ldr",
        "not read",
        MODULE_SET_LOADER_LISTS_UNREADABLE,
    ));
    assert!(super::dump::module_set_incomplete(&set));
    let l = lifecycle();
    let other_code = 0x50_0000u64;
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[0x1234]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let mut prepared = l.prepared.clone();
    prepared
        .spans
        .push(ImageSpan::new(other_code, other_code + 0x1000, true, false));
    let t = [ThreadRoots::new(4, 8, (s, s + 8))
        .with_context(s, vec![0; 16])
        .with_ip(other_code + 0x10)];
    let open = [TypesReason::CodeUnread];
    let reasons = [(None, LifecycleReason::ModuleSetIncomplete)];
    let census = super::census(
        &CensusInput::new(&regions, &walked, &prepared, &t, &l.code)
            .with_types_open(&open)
            .with_world_reasons(&reasons),
    );
    assert!(
        !census.types_open.is_empty(),
        "types stay open: {:?}",
        census.types_open
    );
    assert!(census.objects.iter().all(|o| !matches!(
        o.lifecycle,
        Some(Lifecycle {
            state: LifecycleState::Live,
            basis: LifecycleBasis::Complete
        })
    )));
}

/// S6: an undecided header is not a class source, and provenance outranks
/// evidence when the budget is short.
#[test]
fn an_undecided_member_is_unread_and_provenance_outranks_evidence() {
    use super::dump::{ModuleEvidence, Record, rank_and_cut};
    use crate::minidump_modules::{
        HeaderVerdict, ModuleCapture, ModuleExtent, ModuleProvenance, ModuleSet, SetModule,
    };
    let member = |base, provenance, header_verdict| SetModule {
        base,
        size: 0x1000,
        provenance,
        header_verdict,
        name: None,
        other_names: Vec::new(),
        extent: ModuleExtent {
            claimed: 0x1000,
            header: None,
            allocation: None,
            typed: None,
        },
        bytes: ModuleCapture {
            captured: 0,
            header: false,
        },
    };
    let set = ModuleSet {
        modules: vec![
            member(
                0x1000,
                ModuleProvenance::HeaderSweep {
                    section_count: 1,
                    layout: crate::minidump_modules::HeaderLayout::Mapped,
                },
                HeaderVerdict::Undecided,
            ),
            member(
                0x2000,
                ModuleProvenance::HeaderSweep {
                    section_count: 1,
                    layout: crate::minidump_modules::HeaderLayout::Mapped,
                },
                HeaderVerdict::Executable,
            ),
        ],
        ..ModuleSet::default()
    };
    let selected = super::dump::set_records(&[], &set);
    assert!(selected.records.iter().all(|member| member.base != 0x1000));
    assert_eq!(selected.unread, [(0x1000, 0x2000)]);
    assert_eq!(selected.records[0].rank, 0);
    // Same evidence. The listed module is analysed first even though it is
    // later in the list and the budget holds one module.
    let records = [
        Record {
            path: "sweep".into(),
            base: 0x2000,
            size: 0x1000,
            evidence: ModuleEvidence::Directories,
            rank: 0,
        },
        Record {
            path: "listed".into(),
            base: 0x3000,
            size: 0x1000,
            evidence: ModuleEvidence::Nothing,
            rank: 3,
        },
    ];
    let (take, cut) = rank_and_cut(&records, 1, u64::MAX);
    assert_eq!(take, [1]);
    assert_eq!(cut, [0]);
}

/// S9 measurement. Not part of the suite: the witness dumps are not in the
/// repository. Run with `--ignored` and read the line it prints.
#[test]
#[ignore = "reads D:\\rdex-corpus\\witness"]
fn the_witness_corpus_compares_the_stack_descriptor_with_the_teb() {
    use super::dump::stack_source_rows;
    let root = std::path::PathBuf::from(r"D:\rdex-corpus\witness");
    let mut dumps = Vec::new();
    let mut pending = vec![root];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("corpus").flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("dmp") {
                dumps.push(path);
            }
        }
    }
    dumps.sort();
    let mut threads = 0u64;
    let mut both = 0u64;
    let mut equal = 0u64;
    let mut differ = 0u64;
    let mut no_desc = 0u64;
    let mut no_teb = 0u64;
    let mut with_list = 0u64;
    let mut no_list = 0u64;
    let mut res_eq_teb = 0u64;
    let mut res_eq_desc = 0u64;
    let mut res_ne = 0u64;
    let mut no_res = 0u64;
    for path in &dumps {
        let loader = match crate::MinidumpLoader::load(path) {
            Ok(loader) => loader,
            Err(_) => match crate::MinidumpLoader::load_native_view_of_wow64(path) {
                Ok(loader) => loader,
                Err(error) => {
                    eprintln!("SKIP {} {error:#}", path.display());
                    continue;
                }
            },
        };
        let rows = stack_source_rows(&loader);
        let list = rows.first().is_some_and(|row| row.memory_info);
        if list {
            with_list += 1;
        } else {
            no_list += 1;
        }
        for row in rows {
            threads += 1;
            match (row.teb, row.descriptor) {
                (Some(teb), Some(desc)) => {
                    both += 1;
                    if teb == desc {
                        equal += 1;
                    } else {
                        differ += 1;
                        eprintln!(
                            "DIFF {} teb={teb:#x} desc={desc:#x} res={:?}",
                            path.display(),
                            row.reservation
                        );
                    }
                }
                (Some(_), None) => no_desc += 1,
                (None, _) => no_teb += 1,
            }
            if list {
                match (row.teb, row.descriptor, row.reservation) {
                    (Some(teb), Some(desc), Some(res)) => {
                        if res == teb {
                            res_eq_teb += 1;
                        }
                        if res == desc {
                            res_eq_desc += 1;
                        }
                        if res != teb || res != desc {
                            res_ne += 1;
                        }
                    }
                    (Some(_), _, None) => no_res += 1,
                    _ => {}
                }
            }
        }
    }
    println!(
        "dumps={} with_memory_info={} without={} threads={} teb_and_desc={} equal={} differ={} no_desc={} no_teb={} res_eq_teb={} res_eq_desc={} res_ne={} no_res_despite_list={}",
        dumps.len(),
        with_list,
        no_list,
        threads,
        both,
        equal,
        differ,
        no_desc,
        no_teb,
        res_eq_teb,
        res_eq_desc,
        res_ne,
        no_res
    );
    assert!(!dumps.is_empty());
}

/// S9 follow-up, a measurement (run with `--ignored`; the corpus is not in the
/// repository): for every thread world of every witness dump, the TEB's
/// `StackBase`, the end of the memory-info reservation holding the stack, and
/// for the 64-bit world of a WOW64 thread the CPU area `TlsSlots[1]` names and
/// whether `wow64_context` validates it. Prints one line per world and a
/// summary of `(reservation - StackBase, slot - StackBase, reservation - slot,
/// valid)` by leg.
#[test]
#[ignore = "reads D:\rdex-corpus"]
fn the_witness_corpus_measures_the_wow64_stack_gap() {
    use super::dump::{Reservations, stack_allocations, world_stack};
    use crate::teb_worlds::{MemoryWords, TebWidth, TebWords, teb_of_width};
    let root = std::path::PathBuf::from(r"D:\rdex-corpus\witness");
    let mut dumps = Vec::new();
    let mut pending = vec![root];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("corpus").flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("dmp") {
                dumps.push(path);
            }
        }
    }
    dumps.sort();
    let mut summary: BTreeMap<String, u64> = BTreeMap::new();
    for path in &dumps {
        let leg = path
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let loader = match crate::MinidumpLoader::load(path) {
            Ok(loader) => loader,
            Err(_) => match crate::MinidumpLoader::load_native_view_of_wow64(path) {
                Ok(loader) => loader,
                Err(_) => continue,
            },
        };
        let memory = loader.memory_view();
        let words = MemoryWords(&memory);
        let reservations = stack_allocations(&loader).map(|rows| Reservations::of(&rows));
        let presented = match loader.architecture() {
            crate::ProcessArchitecture::X64 => 64,
            _ => 32,
        };
        for (thread_id, listed) in loader.listed_tebs() {
            for (width, bits) in [(TebWidth::Bits64, 64), (TebWidth::Bits32, 32)] {
                let Ok((_low, high)) = world_stack(&words, thread_id, listed, width) else {
                    continue;
                };
                let reservation = reservations
                    .as_ref()
                    .and_then(|r| r.end_at(high.saturating_sub(1)));
                let wow64 = teb_of_width(&words, thread_id, listed, TebWidth::Bits32).is_ok()
                    && teb_of_width(&words, thread_id, listed, TebWidth::Bits64).is_ok();
                let (slot, valid) = if bits == 64 && wow64 {
                    let teb64 = teb_of_width(&words, thread_id, listed, TebWidth::Bits64)
                        .expect("proven above")
                        .address;
                    let slot = words.u64_at(teb64 + 0x1488);
                    let native = crate::thread_context::ThreadContext::from_x86_registers(
                        thread_id,
                        0,
                        0,
                        [0; 8],
                        0,
                        &[0u8; 512],
                    );
                    let valid = crate::wow64_context::thirty_two_bit_context(
                        &memory,
                        &native,
                        crate::wow64_context::CODE_SELECTOR_64,
                        teb64,
                    )
                    .is_ok();
                    (slot, Some(valid))
                } else {
                    (None, None)
                };
                let d = |a: Option<u64>, b: Option<u64>| match (a, b) {
                    (Some(a), Some(b)) => {
                        let v = i128::from(a) - i128::from(b);
                        if v < 0 {
                            format!("-{:#x}", -v)
                        } else {
                            format!("{v:#x}")
                        }
                    }
                    _ => "-".to_string(),
                };
                let line = format!(
                    "presented={presented} world={bits} wow64={wow64} res-base={} slot-base={} res-slot={} valid={valid:?}",
                    d(reservation, Some(high)),
                    d(slot, Some(high)),
                    d(reservation, slot),
                );
                eprintln!("GAP {leg}/{name} thread {thread_id} {line}");
                *summary.entry(format!("{leg} {line}")).or_default() += 1;
            }
        }
    }
    for (key, count) in &summary {
        eprintln!("SUM {count:5} {key}");
    }
    assert!(!dumps.is_empty());
}

/// The S1-S8 review's open survivors in `unread_scanned` and `section_rows`,
/// each pinned by a shape the earlier fixtures did not have: a DOS header
/// with only one of its two magic bytes, a section half readable under
/// `Stretch::Unknown`, a section longer than the page budget, and a
/// `stretch_at` that answers an end at the address it was asked (the trait
/// does not promise more; the clamp to `at + 1` is what keeps the walk
/// moving).
#[test]
fn unread_scanned_walks_every_shape_a_stretch_can_answer() {
    use remu64::error::EmulatorError;
    use remu64::memory::{MemoryRegionMut, MemoryRegionRef, Stretch};
    const BASE: u64 = 0x10_0000;
    /// A PE header with `sections` as `(name, rva, virtual size)`.
    fn headers(sections: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x86..0x88].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        b[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        for (i, &(name, rva, size)) in sections.iter().enumerate() {
            let sec = 0x188 + i * 40;
            b[sec..sec + name.len()].copy_from_slice(name.as_bytes());
            b[sec + 8..sec + 12].copy_from_slice(&size.to_le_bytes());
            b[sec + 12..sec + 16].copy_from_slice(&rva.to_le_bytes());
        }
        b
    }
    /// The header page, then zeros readable up to `readable_to`; every
    /// other read fails. `stretch` answers `stretch_at`.
    struct Mem {
        bytes: Vec<u8>,
        readable_to: u64,
        stretch: fn(u64) -> Stretch,
    }
    impl MemoryTrait for Mem {
        fn find_region(&self, _: u64) -> Option<MemoryRegionRef<'_>> {
            None
        }
        fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
            None
        }
        fn permissions(&self, addr: u64) -> remu64::error::Result<Permission> {
            Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: remu64::AccessKind::Read,
            })
        }
        fn map(&mut self, _: u64, _: usize, _: Permission) -> remu64::error::Result<()> {
            Ok(())
        }
        fn unmap(&mut self, _: u64, _: usize) -> remu64::error::Result<()> {
            Ok(())
        }
        fn protect(&mut self, _: u64, _: usize, _: Permission) -> remu64::error::Result<()> {
            Ok(())
        }
        fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::error::Result<()> {
            let fail = Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: buf.len(),
                kind: remu64::AccessKind::Read,
            });
            let Some(last) = addr.checked_add(buf.len() as u64) else {
                return fail;
            };
            if addr < BASE || last > self.readable_to {
                return fail;
            }
            buf.fill(0);
            let start = (addr - BASE) as usize;
            if start < self.bytes.len() {
                let n = buf.len().min(self.bytes.len() - start);
                buf[..n].copy_from_slice(&self.bytes[start..start + n]);
            }
            Ok(())
        }
        fn stretch_at(&self, addr: u64) -> Stretch {
            (self.stretch)(addr)
        }
    }
    let unknown = |_: u64| Stretch::Unknown;
    let text = [".text".to_string()];
    let both = [".text".to_string(), ".data".to_string()];

    // Only one of the two DOS magic bytes: not an image, nothing named.
    // `||` turned `&&` between the length and either byte would read on.
    for (at, byte) in [(0usize, b'X'), (1, b'X')] {
        let mut bytes = headers(&[(".text", 0x1000, 0x2000)]);
        bytes[at] = byte;
        let mem = Mem {
            bytes,
            readable_to: BASE + 0x1000,
            stretch: unknown,
        };
        assert!(
            super::dump::unread_scanned(&mem, BASE, &text).is_empty(),
            "a header whose byte {at} is not the DOS magic names no section"
        );
    }

    // Unknown stretches, the first page of the section readable and the
    // second not: one page absent. A walk that takes the whole section in
    // one step (`at * PAGE` for `at / PAGE`) reads the first byte only.
    let half = Mem {
        bytes: headers(&[(".text", 0x1000, 0x2000)]),
        readable_to: BASE + 0x2000,
        stretch: unknown,
    };
    assert_eq!(
        super::dump::unread_scanned(&half, BASE, &text),
        ["`.text` (0x1000 of 0x2000 bytes)".to_string()]
    );

    // A section one page longer than the page budget: the walk stops at
    // MAX_PAGES_ASKED pages and says how many bytes it found absent there.
    let long = Mem {
        bytes: headers(&[(".text", 0x1000, 0x1000_1000)]),
        readable_to: BASE + 0x1000,
        stretch: unknown,
    };
    assert_eq!(
        super::dump::unread_scanned(&long, BASE, &text),
        ["`.text` (0x10000000 of 0x10001000 bytes)".to_string()]
    );

    // An absent stretch whose end is the address asked: the clamp moves the
    // walk one byte, so the whole section is still counted.
    let stuck_absent = Mem {
        bytes: headers(&[(".text", 0x1000, 0x2000)]),
        readable_to: BASE + 0x3000,
        stretch: |addr| Stretch::Absent { end: addr },
    };
    assert_eq!(
        super::dump::unread_scanned(&stuck_absent, BASE, &text),
        ["`.text` (0x2000 of 0x2000 bytes)".to_string()]
    );

    // A held stretch whose end is the address asked, before an absent
    // section: the walk moves through the held one and has budget left for
    // the next. A walk that stood still would spend every page asking.
    let stuck_held = Mem {
        bytes: headers(&[(".text", 0x1000, 0x2000), (".data", 0x3000, 0x1000)]),
        readable_to: BASE + 0x4000,
        stretch: |addr| {
            if addr < BASE + 0x3000 {
                Stretch::Held { end: addr }
            } else {
                Stretch::Absent { end: BASE + 0x4000 }
            }
        },
    };
    assert_eq!(
        super::dump::unread_scanned(&stuck_held, BASE, &both),
        ["`.data` (0x1000 of 0x1000 bytes)".to_string()]
    );
}

/// The S7 ruling narrowed (2026-10-09): a module-set condition fails every
/// certificate only when it can leave code the census does not see — a
/// source not consulted, an undecided header or region (`PE0226`,
/// `PE0230`), the fallback. An unproven extent (`PE0227`) does not; the
/// member's range past what is proven is an uncertain tail instead.
#[test]
fn an_unproven_extent_alone_leaves_the_module_set_complete_for_the_census() {
    use crate::diagnostics::{
        MODULE_SET_EXTENT_NOT_PROVEN, MODULE_SET_LAYOUT_UNDECIDED,
        MODULE_SET_LOADER_LISTS_UNREADABLE, Refusal,
    };
    use crate::minidump_modules::{
        HeaderVerdict, ModuleCapture, ModuleExtent, ModuleProvenance, ModuleSet, SetModule,
    };
    let member = |base: u64, claimed: u64, header, allocation| SetModule {
        base,
        size: claimed,
        provenance: ModuleProvenance::Listed,
        header_verdict: HeaderVerdict::Undecided,
        name: None,
        other_names: Vec::new(),
        extent: ModuleExtent {
            claimed,
            header,
            allocation,
            typed: None,
        },
        bytes: ModuleCapture {
            captured: 0,
            header: false,
        },
    };
    let mut set = ModuleSet {
        modules: vec![
            // The allocation ends 0x1000 short of the header's SizeOfImage.
            member(0x1000_0000, 0x3000, Some(0x3000), Some(0x2000)),
            // The header declares less than the claim.
            member(0x2000_0000, 0x4000, Some(0x1000), Some(0x4000)),
            // Proven.
            member(0x3000_0000, 0x2000, Some(0x2000), Some(0x2000)),
            // No header: nothing of it is proven.
            member(0x4000_0000, 0x2000, None, Some(0x2000)),
        ],
        ..ModuleSet::default()
    };
    set.diagnostics.push(Refusal::degraded(
        "0x10000000",
        "contradicted",
        MODULE_SET_EXTENT_NOT_PROVEN,
    ));
    assert!(!super::dump::module_set_incomplete(&set), "PE0227 alone");
    let listed = vec![
        ("a".to_string(), 0x1000_0000, 0x3000),
        ("b".to_string(), 0x2000_0000, 0x4000),
        ("c".to_string(), 0x3000_0000, 0x2000),
        ("d".to_string(), 0x4000_0000, 0x2000),
    ];
    let selected = super::dump::set_records(&listed, &set);
    assert!(!selected.incomplete);
    assert_eq!(selected.records.len(), 4, "every member is still analysed");
    assert_eq!(
        selected.uncertain,
        [
            (0x1000_2000, 0x1000_3000),
            (0x2000_1000, 0x2000_4000),
            (0x4000_0000, 0x4000_2000),
        ]
    );
    // What a source not consulted, or an undecided header, still does.
    for code in [
        MODULE_SET_LOADER_LISTS_UNREADABLE,
        MODULE_SET_LAYOUT_UNDECIDED,
    ] {
        let mut more = set.clone();
        more.diagnostics.push(Refusal::degraded("x", "y", code));
        assert!(super::dump::module_set_incomplete(&more), "{code}");
    }
}

/// The uncertain tail of a member is a frame boundary the census cannot see
/// past, as unread code is — a return address in it leaves unknown what it
/// may hide, an instruction pointer in it fails the certificate — and it
/// does not open the types: the member's types were read. A stack that
/// holds nothing in it is certified as before.
#[test]
fn an_uncertain_tail_is_an_unseen_frame_and_leaves_the_types_closed() {
    let l = lifecycle();
    let quiet = 0x7f00_0000u64;
    // The tail lies inside the member's executable section: a header that
    // declares more than its allocation holds (the kernel32 shape before
    // 4da3ad38).
    let tail = quiet + 0x1000;
    let mut prepared = l.prepared.clone();
    prepared
        .spans
        .push(ImageSpan::new(quiet, quiet + 0x2000, true, false));
    prepared.uncertain_code = vec![(tail, tail + 0x1000)];
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);

    // Nothing on the stack in the tail: live on a complete basis, types closed.
    let words = stack(&[quiet + 0x20]);
    let regions = [(a, oa.as_slice()), (s, words.as_slice())];
    let t = [ThreadRoots::new(4, 8, (s, s + 8))
        .with_context(s, vec![0; 16])
        .with_ip(quiet + 0x10)];
    let census = run(&regions, &walked, &prepared, &t, &l.code);
    assert!(claims_live(&census, a), "{:?}", reasons_at(&census, a));
    assert!(census.types_open.is_empty(), "{:?}", census.types_open);

    // A return address in the tail inside the frame that may work on it.
    let inner = stack(&[tail + 5, l.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, inner.as_slice())];
    let t = [ThreadRoots::new(4, 8, (s, s + 0x18))
        .with_context(s, vec![0; 16])
        .with_ip(quiet + 0x10)];
    let census = run(&regions, &walked, &prepared, &t, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert!(is_unknown(o), "{o:?}");
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::UnreadFrame),
        "{:?}",
        reasons_at(&census, a)
    );
    assert!(
        !census.types_open.contains(&TypesReason::CodeUnread),
        "{:?}",
        census.types_open
    );

    // The instruction pointer in the tail.
    let regions = [(a, oa.as_slice()), (s, words.as_slice())];
    let t = [ThreadRoots::new(4, 8, (s, s + 8))
        .with_context(s, vec![0; 16])
        .with_ip(tail + 0x10)];
    let census = run(&regions, &walked, &prepared, &t, &l.code);
    assert!(!claims_live(&census, a));
    assert!(
        reasons_at(&census, a).contains(&LifecycleReason::IpNotRead),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// Only a preparation ceiling other than the deleting-destructor search cuts
/// every lifecycle: a refusal of another code, or that search's own ceiling,
/// leaves the parked constructor deciding (fix round G4, M-4). Closes the
/// open survivor `replace && with || in LifeAnalysis::new_under`.
#[test]
fn only_a_store_ceiling_cuts_every_lifecycle() {
    let a = 0x40_0000u64;
    let s = 0x30_0000u64;
    for (code, subject) in [
        (CENSUS_STACK_UNBOUNDED, "vptr stores"),
        (CENSUS_ANALYSIS_CAPPED, super::prepare::SEED_SEARCH),
    ] {
        let mut l = lifecycle();
        l.prepared
            .refusals
            .push(refused(code, subject, "a refusal"));
        let oa = object(l.vt);
        let bytes = stack(&[l.ctor_ret, a]);
        let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
        let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
        let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
        let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
        assert_eq!(
            life_at(&census, a),
            Some("in_construction"),
            "{code} {subject}: {:?}",
            reasons_at(&census, a)
        );
    }
}
