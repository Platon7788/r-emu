use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

use super::*;
use crate::diagnostics::{CENSUS_ANALYSIS_CAPPED, CENSUS_STACK_UNBOUNDED};
use crate::dump_heap::{
    BlockOrigin, BlockProof, BlockState, Discovery, FrontEnd, Heap, HeapBlock, HeapKind, HeapWidth,
    LayoutFamily,
};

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

fn state_at(census: &Census, start: u64) -> Option<&'static str> {
    census
        .objects
        .iter()
        .find(|o| o.start == start)
        .map(|o| o.state)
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
        at(global).map(|o| (o.state, o.location)),
        Some(("live", "global"))
    );
    assert_eq!(state_at(&census, live), Some("live"));
    assert!(
        at(decoy).is_none(),
        "a zeroed copy of a vptr is not an object"
    );
    assert_eq!(state_at(&census, freed), Some("stale"));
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
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    assert_eq!(census.objects.len(), 2, "{:?}", census.objects);
    let owner = census.objects.iter().find(|o| o.start == obj).unwrap();
    assert_eq!(owner.state, "live");
    assert_eq!(owner.tier, "proven");
    assert_eq!(owner.exactness, "exact");
    assert_eq!(owner.class_vftable, primary);
    let inner = census
        .objects
        .iter()
        .find(|o| o.start == obj + 0x20)
        .unwrap();
    assert_eq!(inner.state, "embedded");
    assert_eq!(inner.location, "embedded");
}

#[test]
fn an_array_cookie_marks_elements_and_a_pool_free_list_marks_stale() {
    let vt = 0x10_0000u64;
    let arr = 0x50_0000u64;
    let mut bytes = vec![0u8; 0x30];
    bytes[0..8].copy_from_slice(&2u64.to_le_bytes());
    bytes[8..16].copy_from_slice(&vt.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&vt.to_le_bytes());
    let pool = 0x60_0000u64;
    let mut pool_bytes = vec![0u8; 0x80];
    let slot0 = pool + 0x20;
    let slot1 = pool + 0x40;
    pool_bytes[8..16].copy_from_slice(&slot1.to_le_bytes());
    pool_bytes[0x20..0x28].copy_from_slice(&vt.to_le_bytes());
    pool_bytes[0x28] = 1;
    pool_bytes[0x40..0x48].copy_from_slice(&vt.to_le_bytes());
    let regions = [(arr, bytes.as_slice()), (pool, pool_bytes.as_slice())];
    let prepared = Prepared::from_heads(vec![head(vt, vt, 0, 1)]);
    let walked = heaps(vec![
        block(arr, 0x30, BlockState::Busy),
        block(pool, 0x80, BlockState::Busy),
    ]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    let elements: Vec<_> = census
        .objects
        .iter()
        .filter(|o| o.location == "array")
        .collect();
    assert_eq!(elements.len(), 2, "{:?}", census.objects);
    assert!(elements.iter().all(|o| o.state == "array_element"));
    let stale = census.objects.iter().find(|o| o.start == slot1).unwrap();
    assert_eq!(stale.state, "stale");
    assert_eq!(stale.location, "pool");
    assert_eq!(state_at(&census, slot0), Some("live"));
}

/// A class's constructor and destructor, both storing its vftable, each
/// with a call whose return address a parked thread's stack holds.
struct Lifecycle {
    vt: u64,
    ctor_ret: u64,
    dtor_ret: u64,
    /// A code word inside the constructor that no call precedes.
    ctor_not_ret: u64,
    prepared: Prepared,
    code: OwnedMemory,
}

fn lifecycle() -> Lifecycle {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    let ctor = text;
    let dtor = text + 0x100;
    // ctor: lea rax,[rip+..] (the store), call rel32, nop..; dtor alike.
    let mut bytes = vec![0x90u8; 0x200];
    for f in [0usize, 0x100] {
        bytes[f + 0x10] = 0xe8;
        bytes[f + 0x11..f + 0x15].copy_from_slice(&0u32.to_le_bytes());
    }
    let code = code_at(text, &bytes);
    let prepared = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        stores: vec![
            VptrStore {
                at: ctor + 2,
                head: vt,
                destructor: false,
            },
            VptrStore {
                at: dtor + 2,
                head: vt,
                destructor: true,
            },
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
        refusals: Vec::new(),
    };
    Lifecycle {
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
    assert_eq!(state_at(&census, a), Some("in_construction"));
    assert_eq!(state_at(&census, b), Some("in_destruction"));
    assert!(census.refusals.is_empty(), "{:?}", census.refusals);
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
    assert_eq!(state_at(&census, a), Some("in_construction"));
    let on_stack = census.objects.iter().find(|o| o.start == s + 0x10);
    assert_eq!(on_stack.map(|o| o.location), Some("stack"));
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
    assert_eq!(o.state, "live");
    assert_eq!(o.exactness, "at_least");
    assert!(o.proofs.contains(&"object.lifecycle.unknown"), "{o:?}");
    assert!(!o.proofs.contains(&"object.reach.stack"), "{o:?}");
    assert_eq!(census.refusals.len(), 1);
    assert_eq!(census.refusals[0].code, CENSUS_STACK_UNBOUNDED);
    assert!(census.refusals[0].subject.contains("thread 7"));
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
    let why = "PE0204: thread 7's TEB64 is not proven";
    let cases = [
        (
            ThreadRoots::new(7, 8, (s, s + 0x10)).without_context(why.to_string()),
            why.to_string(),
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
        assert!(o.proofs.contains(&"object.lifecycle.unknown"), "{o:?}");
        assert_eq!(census.refusals.len(), 1, "{:?}", census.refusals);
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
        .without_context("PE0208: no CPU area".to_string())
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
    assert_eq!(o.state, "live");
    assert!(o.proofs.contains(&"object.lifecycle.unknown"), "{o:?}");
}

/// A register holds the object as well as a stack word does.
#[test]
fn a_register_holds_the_object_for_its_thread() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.dtor_ret, 0]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![0, a])];
    let census = run(&regions, &walked, &l.prepared, &threads, &l.code);
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(o.state, "in_destruction");
    assert!(o.proofs.contains(&"object.reach.register"), "{o:?}");
}

#[test]
fn write_facts_names_each_refusal_by_its_code() {
    let census = Census {
        status: "ok",
        candidates: 0,
        unverified: 0,
        objects: Vec::new(),
        words: Vec::new(),
        refusals: vec![refused(
            CENSUS_STACK_UNBOUNDED,
            "thread 7 32-bit stack",
            "x",
        )],
    };
    let mut out = String::new();
    write_facts(&mut out, &census);
    assert_eq!(
        out,
        "census\tok\t0\t0\ncrefusal\tPE0191\tthread 7 32-bit stack\n"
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
    assert_eq!(census.status, "ok");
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
            VptrStore {
                at: dtor,
                head: vt,
                destructor: true,
            },
            VptrStore {
                at: ctor,
                head: vt,
                destructor: false,
            },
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
        refusals: Vec::new(),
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
    assert_eq!(state_at(&census, a), Some("in_construction"));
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
    assert_eq!(o.state, "live");
    assert!(o.proofs.contains(&"object.lifecycle.unknown"), "{o:?}");
}

/// An object in the deciding function's own frame was built there in
/// place: that function does not judge it. One past the next return
/// address above is in an outer frame, and is judged.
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
    assert_eq!((o.state, o.location), ("live", "stack"), "{o:?}");
    assert!(
        !o.proofs.iter().any(|p| p.starts_with("object.lifecycle")),
        "{o:?}"
    );
    // [s] ctor return; [s+8] another return address: the frame boundary;
    // [s+0x10] the object, in the outer frame.
    let outer = stack(&[l.ctor_ret, l.dtor_ret, l.vt, 1, s + 0x10]);
    let regions = [(s, outer.as_slice())];
    let threads = [ThreadRoots::new(1, 8, (s, s + 0x28)).with_context(s, vec![])];
    let census = run(&regions, &heaps(vec![]), &l.prepared, &threads, &l.code);
    assert_eq!(state_at(&census, s + 0x10), Some("in_construction"));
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
        census.objects.iter().all(|o| o.state == "in_construction"),
        "{:?}",
        census.objects.iter().find(|o| o.state != "in_construction")
    );
    assert!(census.refusals.is_empty(), "{:?}", census.refusals);

    let mut sorted = regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let (stacks, short) = read_stacks(&threads, &Mem { regions: &sorted });
    assert!(!short);
    let life = super::Lifecycle::new(
        &l.prepared,
        &stacks,
        short,
        &l.code,
        &crate::cancel::Checkpoint::never(),
    )
    .unwrap();
    assert_eq!(
        life.addresses,
        DISTINCT as usize + 1,
        "each distinct code word is decoded once"
    );
    assert_eq!(
        life.steps, 0,
        "a measured extent names each function: no flow is decoded"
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
    // One measured function of nops storing the vftable at +2, with one
    // call at +0x10.
    let mut b = vec![0x90u8; len as usize];
    b[0x10] = 0xe8;
    b[0x11..0x15].copy_from_slice(&0u32.to_le_bytes());
    let code = code_at(text, &b);
    let prepared = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        stores: vec![VptrStore {
            at: text + 2,
            head: vt,
            destructor: false,
        }],
        spans: vec![ImageSpan {
            start: text,
            end: text + len,
            executable: true,
            writable: false,
        }],
        functions: vec![FunctionSpan::new(text, Some(text + len))],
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
    assert_eq!(o.state, "live");
    assert!(o.proofs.contains(&"object.lifecycle.unknown"), "{o:?}");
    let capped: Vec<_> = census
        .refusals
        .iter()
        .map(|r| (r.code, r.subject.as_str()))
        .collect();
    assert_eq!(capped, vec![(CENSUS_ANALYSIS_CAPPED, "return addresses")]);
    // Below the ceiling the same thread decides.
    let threads = [ThreadRoots::new(2, 8, (s2, s2 + b2.len() as u64)).with_context(s2, vec![])];
    let census = run(&regions, &walked, &prepared, &threads, &code);
    assert_eq!(state_at(&census, a), Some("in_construction"));
    assert!(census.refusals.is_empty(), "{:?}", census.refusals);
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
    assert_eq!(o.state, "live");
    assert!(o.proofs.contains(&"object.lifecycle.unknown"), "{o:?}");
    assert_eq!(census.refusals.len(), 1);
    assert_eq!(census.refusals[0].subject, "vptr stores");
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
        vptr_at: Vec::new(),
        exactness: "exact",
        state: "live",
        location: "stack",
        place: Place::Stack,
        bounded,
        proofs: Vec::new(),
        user: None,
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
    assert_eq!(left, 100 - 4, "four words held: two in each range");
    let mut left = 3;
    assert!(header_slots(&mem, user, first, 8, &mut left).is_none());
}
