//! Task K2 mutation sweep (2026-10-06): the tests that close the survivors
//! cargo-mutants found in `objects/{mod,prepare,dataflow}.rs`. Each test
//! names the behaviour it pins; `rdex/tests/mutants.recorded` names the
//! mutants each one kills.

use super::*;

/// A one-vftable class at `vt`, a busy heap block at each of `heap`.
fn circle_prepared(vt: u64, data: Option<(u64, bool)>) -> Prepared {
    Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        spans: data
            .map(|(at, executable)| vec![ImageSpan::new(at, at + 0x1000, executable, true)])
            .unwrap_or_default(),
        ..Prepared::default()
    }
}

/// `vt` then a tail: `0x5a` (a real instance) or zeros (a copy).
fn instance(vt: u64, tail: u8) -> Vec<u8> {
    let mut b = vec![0u8; 0x20];
    b[..8].copy_from_slice(&vt.to_le_bytes());
    b[8] = tail;
    b
}

/// The decoy rule's evidence is a real instance proven by more than its
/// heap block: one with two vptrs, or one on a stack or in a module's data.
/// A heap instance with one vptr is no such proof, so a zero-tailed copy
/// beside it is reported, not withheld.
#[test]
fn a_strong_tail_is_shown_only_by_an_instance_proven_elsewhere() {
    let vt = 0x10_0000u64;
    let (live, decoy) = (0x30_0000u64, 0x30_1000u64);
    let (live_b, decoy_b) = (instance(vt, 0x5a), instance(vt, 0));
    let walked = heaps(vec![
        block(live, 0x20, BlockState::Busy),
        block(decoy, 0x20, BlockState::Busy),
    ]);
    // Heap only: the copy is reported.
    let regions = [(live, live_b.as_slice()), (decoy, decoy_b.as_slice())];
    let census = run(
        &regions,
        &walked,
        &circle_prepared(vt, None),
        &[],
        &OwnedMemory::new(),
    );
    assert_eq!(state_at(&census, decoy), Some("live"), "heap-only evidence");
    // A global instance with a tail: the copy is withheld.
    let global = 0x20_0000u64;
    let g = instance(vt, 0x5a);
    let regions = [
        (global, g.as_slice()),
        (live, live_b.as_slice()),
        (decoy, decoy_b.as_slice()),
    ];
    let p = circle_prepared(vt, Some((global, false)));
    let census = run(&regions, &walked, &p, &[], &OwnedMemory::new());
    assert_eq!(state_at(&census, decoy), None, "a global instance's tail");
    // A stack instance with a tail: the copy is withheld.
    let s = 0x50_0000u64;
    let st = instance(vt, 0x5a);
    let regions = [
        (live, live_b.as_slice()),
        (decoy, decoy_b.as_slice()),
        (s, st.as_slice()),
    ];
    let t = [ThreadRoots::new(1, 8, (s, s + 0x20)).with_context(s, vec![])];
    let census = run(
        &regions,
        &walked,
        &circle_prepared(vt, None),
        &t,
        &OwnedMemory::new(),
    );
    assert_eq!(state_at(&census, s), Some("live"), "{:?}", census.objects);
    assert_eq!(state_at(&census, decoy), None, "a stack instance's tail");
    // A heap instance with two vptrs: the copy (one vptr) is withheld.
    let (primary, second) = (0x10_0000u64, 0x10_0100u64);
    let mut mi = vec![0u8; 0x30];
    mi[..8].copy_from_slice(&primary.to_le_bytes());
    mi[8] = 0x5a;
    mi[0x10..0x18].copy_from_slice(&second.to_le_bytes());
    mi[0x18] = 0x5a;
    let regions = [(live, mi.as_slice()), (decoy, decoy_b.as_slice())];
    let p = Prepared::from_heads(vec![
        head(primary, primary, 0, 2),
        head(second, primary, 0x10, 2),
    ]);
    let walked = heaps(vec![
        block(live, 0x30, BlockState::Busy),
        block(decoy, 0x20, BlockState::Busy),
    ]);
    let census = run(&regions, &walked, &p, &[], &OwnedMemory::new());
    assert_eq!(state_at(&census, live), Some("live"));
    assert_eq!(state_at(&census, decoy), None, "a two-vptr instance's tail");
}

/// A pointer to an object counts from a module's data — a writable,
/// non-executable span — and from no other span: a word in code that
/// equals an object's start reaches nothing.
#[test]
fn global_reach_is_read_from_writable_data_only() {
    let vt = 0x10_0000u64;
    let a = 0x30_0000u64;
    let o = instance(vt, 0x5a);
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let span = 0x60_0000u64;
    let mut word = vec![0u8; 0x10];
    word[..8].copy_from_slice(&a.to_le_bytes());
    let reach = |executable: bool, writable: bool| {
        let regions = [(a, o.as_slice()), (span, word.as_slice())];
        let p = Prepared {
            heads: vec![head(vt, vt, 0, 1)],
            spans: vec![ImageSpan::new(span, span + 0x1000, executable, writable)],
            ..Prepared::default()
        };
        let census = run(&regions, &walked, &p, &[], &OwnedMemory::new());
        let o = census
            .objects
            .iter()
            .find(|o| o.start == a)
            .unwrap()
            .clone();
        o.proofs.contains(&ObjectProof::ReachGlobal)
    };
    assert!(reach(false, true), "writable data");
    assert!(!reach(true, true), "writable code");
    assert!(!reach(true, false), "code");
    assert!(!reach(false, false), "read-only data");
}

/// A pointer to any of an object's vptrs reaches it, not only one to its
/// start (ruling R7): a word naming the second vptr's address alone.
#[test]
fn a_pointer_to_a_secondary_vptr_reaches_the_object() {
    let (primary, second) = (0x10_0000u64, 0x10_0100u64);
    let a = 0x30_0000u64;
    let mut mi = vec![0u8; 0x30];
    mi[..8].copy_from_slice(&primary.to_le_bytes());
    mi[0x10..0x18].copy_from_slice(&second.to_le_bytes());
    let data = 0x60_0000u64;
    let mut word = vec![0u8; 0x10];
    word[..8].copy_from_slice(&(a + 0x10).to_le_bytes());
    let regions = [(a, mi.as_slice()), (data, word.as_slice())];
    let p = Prepared {
        heads: vec![head(primary, primary, 0, 2), head(second, primary, 0x10, 2)],
        spans: vec![ImageSpan::new(data, data + 0x1000, false, true)],
        ..Prepared::default()
    };
    let walked = heaps(vec![block(a, 0x30, BlockState::Busy)]);
    let census = run(&regions, &walked, &p, &[], &OwnedMemory::new());
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert!(o.proofs.contains(&ObjectProof::ReachGlobal), "{o:?}");
}

/// `object.stack.unbounded` is said of an object on a stack the census
/// read whole for want of a stack pointer, and of no other.
#[test]
fn only_an_unbounded_stack_object_says_so() {
    let vt = 0x10_0000u64;
    let s = 0x50_0000u64;
    let st = instance(vt, 0x5a);
    let regions = [(s, st.as_slice())];
    let p = circle_prepared(vt, None);
    let walked = heaps(vec![]);
    let bounded = [ThreadRoots::new(1, 8, (s, s + 0x20)).with_context(s, vec![])];
    let census = run(&regions, &walked, &p, &bounded, &OwnedMemory::new());
    let o = census.objects.iter().find(|o| o.start == s).unwrap();
    assert!(!o.proofs.contains(&ObjectProof::StackUnbounded), "{o:?}");
    // Unbounded, and with a second object so it is not withheld as isolated.
    let st2 = {
        let mut b = instance(vt, 0x5a);
        b.extend(instance(vt, 0x5a));
        b
    };
    let regions = [(s, st2.as_slice())];
    let unbounded = [ThreadRoots::new(1, 8, (s, s + 0x40))];
    let census = run(&regions, &walked, &p, &unbounded, &OwnedMemory::new());
    let o = census.objects.iter().find(|o| o.start == s).unwrap();
    assert!(o.proofs.contains(&ObjectProof::StackUnbounded), "{o:?}");
}

/// An object whose class is named "at least" carries the vftable it was
/// seen by, not its class key: here only the secondary vptr was captured.
#[test]
fn an_at_least_object_names_the_vftable_it_was_seen_by() {
    let (primary, second) = (0x10_0000u64, 0x10_0100u64);
    let a = 0x30_0000u64;
    let mut b = vec![0u8; 0x30];
    b[0x10..0x18].copy_from_slice(&second.to_le_bytes());
    b[0x18] = 1;
    let regions = [(a, b.as_slice())];
    let p = Prepared::from_heads(vec![
        head(primary, primary, 0, 2),
        head(second, primary, 0x10, 2),
    ]);
    let walked = heaps(vec![block(a, 0x30, BlockState::Busy)]);
    let census = run(&regions, &walked, &p, &[], &OwnedMemory::new());
    let o = census.objects.iter().find(|o| o.start == a).unwrap();
    assert_eq!(
        (o.exactness, o.class_vftable),
        (ClassExactness::AtLeast, second),
        "{o:?}"
    );
}

/// `unverified` is the candidate words no object used: one object of one
/// vptr and one vptr-like word nowhere an object can be.
#[test]
fn unverified_counts_the_words_no_object_used() {
    let vt = 0x10_0000u64;
    let (a, nowhere) = (0x30_0000u64, 0x70_0000u64);
    let o = instance(vt, 0x5a);
    let stray = instance(vt, 0x5a);
    let regions = [(a, o.as_slice()), (nowhere, stray.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let census = run(
        &regions,
        &walked,
        &circle_prepared(vt, None),
        &[],
        &OwnedMemory::new(),
    );
    assert_eq!(census.objects.len(), 1, "{:?}", census.objects);
    assert_eq!((census.candidates, census.unverified), (2, 1));
}

/// A refusal that lists starts lists at most 64 and says how many more —
/// and says nothing of "more" when it listed them all.
#[test]
fn a_listing_refusal_says_how_many_more_only_when_there_are_more() {
    let vt = 0x10_0000u64;
    let global = 0x20_0000u64;
    let g = instance(vt, 0x5a);
    let copy = instance(vt, 0);
    let count = |n: u64| {
        let starts: Vec<u64> = (0..n).map(|k| 0x30_0000 + 0x100 * k).collect();
        let mut regions: Vec<(u64, &[u8])> = vec![(global, g.as_slice())];
        regions.extend(starts.iter().map(|&s| (s, copy.as_slice())));
        let walked = heaps(
            starts
                .iter()
                .map(|&s| block(s, 0x20, BlockState::Busy))
                .collect(),
        );
        let p = circle_prepared(vt, Some((global, false)));
        let census = run(&regions, &walked, &p, &[], &OwnedMemory::new());
        census
            .refusals
            .iter()
            .find(|r| r.subject == "decoy objects")
            .unwrap()
            .message
            .clone()
    };
    let few = count(3);
    assert!(!few.contains(" more"), "{few}");
    let many = count(65);
    assert!(many.contains(" and 1 more"), "{many}");
}

/// The same for the lifecycles a thread left undecided: 65 objects of the
/// class the running function stores, one `PE0197` listing 64 "and 1 more".
#[test]
fn an_undecided_lifecycle_refusal_says_how_many_more() {
    let l = lifecycle();
    let starts: Vec<u64> = (0..65u64).map(|k| 0x40_0000 + 0x100 * k).collect();
    let o = object(l.vt);
    let mut regions: Vec<(u64, &[u8])> = starts.iter().map(|&s| (s, o.as_slice())).collect();
    let s = 0x30_0000u64;
    let word = stack(&[0x1234]);
    regions.push((s, word.as_slice()));
    regions.sort_by_key(|r| r.0);
    let walked = heaps(
        starts
            .iter()
            .map(|&a| block(a, 0x20, BlockState::Busy))
            .collect(),
    );
    // The thread is running inside the constructor: every object of the
    // class is unknown (`running`).
    let t = [ThreadRoots::new(4, 8, (s, s + 8))
        .with_context(s, vec![0; 16])
        .with_ip(l.ctor_ret)];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    let msgs: Vec<&str> = census
        .refusals
        .iter()
        .filter(|r| {
            r.subject.ends_with("lifecycle")
                && r.code == crate::diagnostics::CENSUS_LIFECYCLE_UNDECIDED
        })
        .map(|r| r.message.as_str())
        .collect();
    assert!(
        msgs.iter()
            .any(|m| m.starts_with("65 object(s)") && m.contains(" and 1 more")),
        "{msgs:?}"
    );
    let census = run(&regions[60..], &walked, &l.prepared, &t, &l.code);
    let msgs: Vec<&str> = census
        .refusals
        .iter()
        .filter(|r| {
            r.subject.ends_with("lifecycle")
                && r.code == crate::diagnostics::CENSUS_LIFECYCLE_UNDECIDED
        })
        .map(|r| r.message.as_str())
        .collect();
    assert!(
        !msgs.is_empty() && msgs.iter().all(|m| !m.contains(" more")),
        "{msgs:?}"
    );
}

/// A captured range that ends inside a word leaves that word unread (no
/// range holds it whole) and the stack not read whole; the next word, in
/// the next range, is read. A range ending on a word boundary loses
/// nothing.
#[test]
fn a_word_straddling_two_ranges_is_not_read_and_says_so() {
    let s = 0x5000_0000u64;
    let bytes: Vec<u8> = (1..=0x18u8).collect();
    let thread = [ThreadRoots::new(1, 8, (s, s + 0x18)).with_context(s, vec![])];
    // Split at 0xc: the word at 8 straddles.
    let regions = [(s, &bytes[..0xc]), (s + 0xc, &bytes[0xc..])];
    let mem = Mem { regions: &regions };
    let (stacks, short, _) = read_stacks_under(&thread, &mem, 64, 64);
    assert!(!short);
    let at: Vec<u64> = stacks[0].words.iter().map(|w| w.0).collect();
    assert_eq!(at, vec![s, s + 0x10]);
    assert!(!stacks[0].read_whole);
    // Split at 8: every word is held whole.
    let regions = [(s, &bytes[..8]), (s + 8, &bytes[8..])];
    let mem = Mem { regions: &regions };
    let (stacks, _, _) = read_stacks_under(&thread, &mem, 64, 64);
    let at: Vec<u64> = stacks[0].words.iter().map(|w| w.0).collect();
    assert_eq!(at, vec![s, s + 8, s + 0x10]);
    assert!(stacks[0].read_whole);
}

/// The census-wide stack budget is shared: what one stack spent, the next
/// does not get.
#[test]
fn the_stack_budget_is_spent_across_stacks() {
    let (s1, s2) = (0x5000_0000u64, 0x5100_0000u64);
    let w = vec![1u8; 0x20];
    let regions = [(s1, w.as_slice()), (s2, w.as_slice())];
    let mem = Mem { regions: &regions };
    let threads = [
        ThreadRoots::new(1, 8, (s1, s1 + 0x20)).with_context(s1, vec![]),
        ThreadRoots::new(2, 8, (s2, s2 + 0x20)).with_context(s2, vec![]),
    ];
    let (stacks, short, _) = read_stacks_under(&threads, &mem, 5, 3);
    assert!(short);
    assert_eq!(stacks[0].words.len(), 3, "the per-stack share");
    assert_eq!(stacks[1].words.len(), 2, "what the first left of the total");
}

/// One frame's verdicts on several heads an object holds: equal verdicts
/// stand, an unknown one wins with its reason, and two decisions that
/// differ are a disagreement.
#[test]
fn a_frames_verdicts_on_several_heads_combine() {
    use super::super::Verdict;
    let ctor = Verdict::Decides(false);
    let dtor = Verdict::Decides(true);
    let running = Verdict::Unknown(LifecycleReason::Running);
    assert!(ctor.and(ctor) == ctor);
    assert!(dtor.and(dtor) == dtor);
    assert!(ctor.and(dtor) == Verdict::Unknown(LifecycleReason::Disagree));
    assert!(running.and(ctor) == running);
    assert!(dtor.and(running) == running);
    assert!(running.and(running) == running);
}

/// A certificate counts how many threads failed each condition, and the
/// `PE0197` says the count: two threads without a context are `(x2)`.
#[test]
fn a_certificate_counts_each_reason_per_thread() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let (s1, s2) = (0x30_0000u64, 0x31_0000u64);
    let w = stack(&[0x1234]);
    let regions = [(s1, w.as_slice()), (s2, w.as_slice()), (a, oa.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [
        ThreadRoots::new(1, 8, (s1, s1 + 8)),
        ThreadRoots::new(2, 8, (s2, s2 + 8)),
    ];
    let mut sorted = regions.to_vec();
    sorted.sort_by_key(|r| r.0);
    let census = run(&sorted, &walked, &l.prepared, &t, &l.code);
    let cert = census
        .refusals
        .iter()
        .find(|r| r.subject == "64-bit lifecycle certificate")
        .unwrap();
    assert!(
        cert.message
            .contains(&format!("{} (x2)", LifecycleReason::NoContext.says())),
        "{}",
        cert.message
    );
}

/// The unnamed function's frame says why: `unnamed`, not a ceiling or an
/// uncertain boundary.
#[test]
fn an_unnamed_function_says_unnamed() {
    let m = missed_start();
    let a = 0x40_0000u64;
    let oa = object(m.vt);
    let s = 0x30_0000u64;
    let bytes = stack32(&[m.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 4, (s, s + 8)).with_context(s, vec![])];
    let census = run(&regions, &walked, &m.prepared, &threads, &m.code);
    let why = reasons_at(&census, a);
    assert!(why.contains(&LifecycleReason::Unnamed), "{why:?}");
    assert!(!why.contains(&LifecycleReason::Capped), "{why:?}");
}

/// A thread whose certificate holds: its stack captured whole as `words`,
/// its context read, its instruction pointer in `quiet` (an executable span
/// that stores nothing, which the caller adds to its `Prepared`).
fn certified(id: u32, s: u64, width: u8, words: usize, quiet: u64) -> ThreadRoots {
    ThreadRoots::new(id, width, (s, s + (words as u64) * u64::from(width)))
        .with_context(s, vec![0; 16])
        .with_ip(quiet + 0x10)
}

/// An object of a class no code stores a head of is not under construction
/// or destruction whatever holds it: `live`, on a complete basis — the judge
/// says so without asking any frame (it used to, and a stack with no frames
/// analysed read as capped).
#[test]
fn an_object_no_code_stores_the_head_of_is_live_whoever_holds_it() {
    let vt = 0x10_0000u64;
    let quiet = 0x7f00_0000u64;
    let a = 0x40_0000u64;
    let o = instance(vt, 0x5a);
    let s = 0x30_0000u64;
    let words = stack(&[0x1234, a]);
    let regions = [(s, words.as_slice()), (a, o.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let p = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        spans: vec![ImageSpan::new(quiet, quiet + 0x1000, true, false)],
        ..Prepared::default()
    };
    let t = [certified(1, s, 8, 2, quiet)];
    let census = run(&regions, &walked, &p, &t, &OwnedMemory::new());
    assert!(claims_live(&census, a), "{:?}", life_at(&census, a));
}

/// The frame just outside a return address is in code the census did not
/// read: the call that reached the function may be that frame's, so its
/// targets do not name it — an uncertain boundary, not an unnamed function.
/// A known return address in between, whose call names the constructor,
/// decides; an unread word between the frame and that caller hides it.
#[test]
fn an_unread_frame_just_outside_leaves_the_function_unnamed_by_its_caller() {
    let m = missed_start();
    let unread = 0x6000_0000u64;
    let mut p = m.prepared.clone();
    p.unread_code = vec![(unread, unread + 0x1000)];
    let a = 0x40_0000u64;
    let oa = object(m.vt);
    let s = 0x30_0000u64;
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let judge = |words: &[u64]| {
        let bytes = stack32(words);
        let regions = [(s, bytes.as_slice()), (a, oa.as_slice())];
        let threads =
            [ThreadRoots::new(1, 4, (s, s + 4 * words.len() as u64)).with_context(s, vec![])];
        let census = run(&regions, &walked, &p, &threads, &m.code);
        (life_at(&census, a), reasons_at(&census, a))
    };
    // [ctor return, the object, an unread word]: uncertain, not unnamed.
    let (life, why) = judge(&[m.ctor_ret, a, unread + 0x10]);
    assert_eq!(life, Some("unknown"));
    assert!(why.contains(&LifecycleReason::UnreadFrame), "{why:?}");
    assert!(!why.contains(&LifecycleReason::Unnamed), "{why:?}");
    // [ctor return, the object, the caller's return, an unread word]: the
    // caller names the constructor.
    let (life, _) = judge(&[m.ctor_ret, a, m.caller_ret, unread + 0x10]);
    assert_eq!(life, Some("in_construction"));
    // [ctor return, the object, an unread word, the caller's return]: the
    // unread frame lies between, so the caller's call need not be this one.
    let (life, why) = judge(&[m.ctor_ret, a, unread + 0x10, m.caller_ret]);
    assert_eq!(life, Some("unknown"), "{why:?}");
}

/// The callee-saved registers are `rbx rbp rsi rdi` and, on x64 only,
/// `r12`..`r15`: an object in r12 of a 64-bit thread is held (and left
/// unknown, a register never decides); the same index of a 32-bit thread's
/// context is no register a call keeps.
#[test]
fn r12_to_r15_are_callee_saved_on_x64_only() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let mut r = vec![0u64; 16];
    r[12] = a;
    let bytes = stack(&[l.dtor_ret, 0]);
    let regions = [(s, bytes.as_slice()), (a, oa.as_slice())];
    let t = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, r.clone())];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    let why = reasons_at(&census, a);
    assert!(why.contains(&LifecycleReason::RegisterUnproven), "{why:?}");
    // A 32-bit world: the stack and the object's vptr are 4 bytes wide.
    let m = missed_start();
    let o32 = object(m.vt);
    let b32 = stack32(&[m.caller_ret, 0]);
    let regions = [(s, b32.as_slice()), (a, o32.as_slice())];
    let t = [ThreadRoots::new(1, 4, (s, s + 8)).with_context(s, r)];
    let census = run(&regions, &walked, &m.prepared, &t, &m.code);
    let why = reasons_at(&census, a);
    assert!(!why.contains(&LifecycleReason::RegisterUnproven), "{why:?}");
}

/// A stack holder decides by the frame its pointer is in; a callee-saved
/// register holding the object too is the innermost running function's,
/// so it matters only where a frame storing the head lies inner to the
/// stack holder's: there the object is unknown (a register never decides),
/// otherwise the stack holder's frame decides.
#[test]
fn a_register_matters_only_for_a_frame_inner_to_the_stack_holder() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let mut r = vec![0u64; 16];
    r[3] = a;
    let judge = |words: &[u64]| {
        let bytes = stack(words);
        let regions = [(s, bytes.as_slice()), (a, oa.as_slice())];
        let t =
            [ThreadRoots::new(1, 8, (s, s + 8 * words.len() as u64)).with_context(s, r.clone())];
        let census = run(&regions, &walked, &l.prepared, &t, &l.code);
        (life_at(&census, a), reasons_at(&census, a))
    };
    // The destructor's frame holds the object, nothing inner: it decides.
    let (life, why) = judge(&[l.dtor_ret, a]);
    assert_eq!(life, Some("in_destruction"), "{why:?}");
    // A constructor's frame inner to it (the holder past the destructor's
    // home space): the register may be that frame's.
    let (life, why) = judge(&[l.ctor_ret, 0, 0, 0, 0, 0, 0, l.dtor_ret, 0, 0, 0, 0, a]);
    assert_eq!(life, Some("unknown"));
    assert!(why.contains(&LifecycleReason::RegisterUnproven), "{why:?}");
}

/// An object that starts exactly where the stack ends is not on it: the
/// frame holding a pointer to it decides, it is not "in its own frame".
#[test]
fn an_object_at_the_stack_end_is_not_on_the_stack() {
    let l = lifecycle();
    let s = 0x30_0000u64;
    let a = s + 0x10;
    let oa = object(l.vt);
    let words = stack(&[l.ctor_ret, a]);
    let mut all = words.clone();
    all.extend(&oa);
    // One region: the stack's two words, then the object in a heap block.
    let regions = [(s, all.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    assert_eq!(
        life_at(&census, a),
        Some("in_construction"),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// The judge's charge for one range query on a stack's uncertain list is
/// `2 × ⌈log2(n + 1)⌉ + 2` probes: with 4096 boundaries (13 bits), 28 per
/// query. The work bound of the C-1 test above rests on this charge being
/// what a binary search does, so it is pinned exactly.
#[test]
fn a_range_query_is_charged_as_a_binary_search() {
    const N: u64 = 4096;
    let mut l = lifecycle();
    let unread = 0x70_0000u64;
    l.prepared.unread_code = vec![(unread, unread + 0x10_0000)];
    let heap = 0x100_0000u64;
    let mut words: Vec<u64> = (0..N).map(|k| unread + 8 + k * 4).collect();
    words.push(l.ctor_ret);
    words.extend([0, 0, 0, 0, 0]);
    words.push(heap);
    let s = 0x3000_0000u64;
    let bytes = stack(&words);
    let regions = [(s, bytes.as_slice())];
    let threads = [ThreadRoots::new(1, 8, (s, s + bytes.len() as u64)).with_context(s, vec![])];
    let (stacks, short, _) = read_stacks(&threads, &Mem { regions: &regions });
    let life = super::super::LifeAnalysis::new(
        &l.prepared,
        &stacks,
        short,
        &l.code,
        &HashSet::from([l.vt]),
        &crate::cancel::Checkpoint::never(),
    )
    .unwrap();
    assert_eq!(life.frames[0].uncertain.len() as u64, N);
    let d = heap_draft(heap, l.vt);
    let before = life.probes.get();
    assert!(matches!(life.judge(&d, &stacks), Judged::Construction));
    // One query for this object: the boundaries inner to its frame.
    assert_eq!(life.probes.get() - before, 28);
}

/// On a stack the census read whole for want of a stack pointer, a frame
/// that would decide the object leaves it unknown (`unbounded`): words
/// above the real stack pointer may be frames that returned.
#[test]
fn a_deciding_frame_on_an_unbounded_stack_leaves_it_unknown() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.ctor_ret, a]);
    let regions = [(s, bytes.as_slice()), (a, oa.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [ThreadRoots::new(1, 8, (s, s + 0x10))];
    let census = run(&regions, &walked, &l.prepared, &t, &l.code);
    let why = reasons_at(&census, a);
    assert!(why.contains(&LifecycleReason::Unbounded), "{why:?}");
}

/// An object on the stack in a frame inner to the deciding function's is
/// not its `this` and is not judged by it — neither "in its own frame"
/// nor under construction.
#[test]
fn an_object_inner_to_the_deciding_frame_is_not_judged_by_it() {
    let l = lifecycle();
    let s = 0x30_0000u64;
    // [s] a word, [s+8] the object (vptr, tail), [s+0x18] the constructor's
    // return address, [s+0x20..] its home space, [s+0x40] a pointer to the
    // object.
    let words = stack(&[0x1234, l.vt, 1, l.ctor_ret, 0, 0, 0, 0, s + 8]);
    let regions = [(s, words.as_slice())];
    let t = [ThreadRoots::new(1, 8, (s, s + words.len() as u64)).with_context(s, vec![])];
    let census = run(&regions, &heaps(vec![]), &l.prepared, &t, &l.code);
    let why = reasons_at(&census, s + 8);
    assert_ne!(life_at(&census, s + 8), Some("in_construction"));
    assert!(!why.contains(&LifecycleReason::OwnFrame), "{why:?}");
}

/// A head with a `cdOffset` places the object by the displacement the dump
/// holds just before the vptr: a vptr at block+0x18 whose displacement
/// word (at +0x14) says 0x18 names the object at the block's start.
#[test]
fn a_cd_offset_displacement_places_the_object() {
    let vt = 0x10_0000u64;
    let a = 0x30_0000u64;
    let mut h = head(vt, vt, 0, 1);
    h.cd_offset = 4;
    let mut bytes = vec![0u8; 0x40];
    bytes[0x14..0x18].copy_from_slice(&0x18i32.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&vt.to_le_bytes());
    bytes[0x20] = 1;
    let regions = [(a, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x40, BlockState::Busy)]);
    let census = run(
        &regions,
        &walked,
        &Prepared::from_heads(vec![h]),
        &[],
        &OwnedMemory::new(),
    );
    let starts: Vec<u64> = census.objects.iter().map(|o| o.start).collect();
    assert_eq!(starts, vec![a]);
}

/// On a map of starts alone, a frame's function is the nearest entry whose
/// own flow reaches the call: the constructor's start in the map names it
/// (a function, not a chained fragment); a start between the call and the
/// return address is nearer but does not reach the call, and the search
/// goes on to the constructor.
#[test]
fn the_nearest_entry_whose_flow_reaches_the_call_names_the_frame() {
    let m = missed_start();
    let a = 0x40_0000u64;
    let oa = object(m.vt);
    let s = 0x30_0000u64;
    let bytes = stack32(&[m.ctor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(1, 4, (s, s + 8)).with_context(s, vec![])];
    let ctor = 0x20_0010u64;
    let judge = |extra: &[FunctionSpan]| {
        let mut p = m.prepared.clone();
        p.functions.extend_from_slice(extra);
        p.functions.sort_by_key(|f| f.start);
        let census = run(&regions, &walked, &p, &threads, &m.code);
        life_at(&census, a)
    };
    assert_eq!(
        judge(&[FunctionSpan::new(ctor, None)]),
        Some("in_construction")
    );
    assert_eq!(
        judge(&[
            FunctionSpan::new(ctor, None),
            FunctionSpan::new(m.ctor_ret, None)
        ]),
        Some("in_construction"),
        "a nearer start that does not reach the call"
    );
    // The constructor's start as a fragment of another function: not an
    // entry, so the frame's function is not named.
    let fragment = FunctionSpan {
        start: ctor,
        end: None,
        owner: 0x20_0040,
    };
    assert_ne!(judge(&[fragment]), Some("in_construction"));
}

thread_local! {
    /// Whether [`judged_under`]'s thread has a stack pointer (it does,
    /// unless a test says otherwise for its own thread).
    static BOUNDED: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// What the frames of one stack say of an object at `a` of class `vt`
/// (width `width`), with the analysis's ceilings given.
fn judged_under(
    words: &[u64],
    width: u8,
    vt: u64,
    a: u64,
    prepared: &Prepared,
    code: &dyn MemoryTrait,
    ceilings: super::super::Ceilings,
) -> Judged {
    let s = 0x30_0000u64;
    let bytes = if width == 8 {
        stack(words)
    } else {
        stack32(words)
    };
    let regions = [(s, bytes.as_slice())];
    let mut thread = ThreadRoots::new(1, width, (s, s + bytes.len() as u64));
    if BOUNDED.with(std::cell::Cell::get) {
        thread = thread.with_context(s, vec![]);
    }
    let threads = [thread];
    let (stacks, short, _) = read_stacks(&threads, &Mem { regions: &regions });
    let life = super::super::LifeAnalysis::new_under(
        prepared,
        &stacks,
        short,
        code,
        &HashSet::from([vt]),
        &crate::cancel::Checkpoint::never(),
        ceilings,
    )
    .unwrap();
    let mut d = heap_draft(a, vt);
    d.width = width;
    life.judge(&d, &stacks)
}

fn reasons_of(j: &Judged) -> Vec<LifecycleReason> {
    match j {
        Judged::Unknown(why) => why.iter().map(|&(_, w)| w).collect(),
        _ => Vec::new(),
    }
}

/// The frame-entry ceiling cuts the frames from the one that would pass it
/// outward: a frame inside it still decides for an object it holds; an
/// object only a frame past it can decide is unknown (`capped`).
#[test]
fn the_frame_entry_ceiling_cuts_from_the_frame_that_passes_it() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let one = super::super::Ceilings {
        code_addresses: usize::MAX,
        frame_entries: 1,
    };
    // [ctor return, the object, dtor return, ...]: the constructor's frame
    // holds it and is the first entry; the destructor's frame, cut, is the
    // next one out.
    let j = judged_under(
        &[l.ctor_ret, a, l.dtor_ret, 0, 0, 0, 0],
        8,
        l.vt,
        a,
        &l.prepared,
        &l.code,
        one,
    );
    assert!(matches!(j, Judged::Construction), "{:?}", reasons_of(&j));
    // The holder past the destructor's home space: only the cut frame
    // could decide.
    let words = [l.ctor_ret, 0, 0, 0, 0, 0, l.dtor_ret, 0, 0, 0, 0, a];
    let j = judged_under(&words, 8, l.vt, a, &l.prepared, &l.code, one);
    assert!(
        reasons_of(&j).contains(&LifecycleReason::Capped),
        "{:?}",
        reasons_of(&j)
    );
    // Without the ceiling, that frame decides.
    let j = judged_under(&words, 8, l.vt, a, &l.prepared, &l.code, Default::default());
    assert!(matches!(j, Judged::Destruction), "{:?}", reasons_of(&j));
}

/// The code-address ceiling cuts the stack from the first word past it:
/// the frames inside it still decide; on a map of starts, a frame that
/// needs its caller's targets is capped (the targets are short for a
/// ceiling), not an uncertain boundary.
#[test]
fn the_code_address_ceiling_cuts_from_the_first_word_past_it() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let two = super::super::Ceilings {
        code_addresses: 2,
        frame_entries: u64::MAX,
    };
    // A third distinct code word, inside the section, after the frames.
    let other = 0x20_0050u64;
    let j = judged_under(
        &[l.ctor_ret, a, l.dtor_ret, other],
        8,
        l.vt,
        a,
        &l.prepared,
        &l.code,
        two,
    );
    assert!(matches!(j, Judged::Construction), "{:?}", reasons_of(&j));
    let m = missed_start();
    let j = judged_under(
        &[m.ctor_ret, a, m.caller_ret, 0x20_0090],
        4,
        m.vt,
        a,
        &m.prepared,
        &m.code,
        two,
    );
    let why = reasons_of(&j);
    assert!(why.contains(&LifecycleReason::Capped), "{why:?}");
    assert!(!why.contains(&LifecycleReason::UnreadFrame), "{why:?}");
}

/// A frame's function at 0x20_0000 (one measured extent) that stores the
/// head at `stores`, a heap object of the class held just above its
/// return address `ret`: the object's lifecycle and its reasons.
fn one_function(
    bytes: &[u8],
    stores: &[u64],
    ret: u64,
) -> (Option<&'static str>, Vec<LifecycleReason>) {
    let vt = 0x10_0000u64;
    let text = 0x20_0000u64;
    let code = code_at(text, bytes);
    let prepared = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        stores: stores.iter().map(|&at| VptrStore::new(at, vt)).collect(),
        spans: vec![ImageSpan::new(text, text + 0x1000, true, false)],
        functions: vec![FunctionSpan::new(text, Some(text + 0x1000))],
        chain_heads: BTreeMap::from([(vt, vec![vt])]),
        seeded_classes: vec![vt],
        ..Prepared::default()
    };
    let a = 0x40_0000u64;
    let oa = object(vt);
    let s = 0x30_0000u64;
    let b = stack(&[ret, a]);
    let regions = [(a, oa.as_slice()), (s, b.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let threads = [ThreadRoots::new(3, 8, (s, s + 0x10)).with_context(s, vec![])];
    let census = run(&regions, &walked, &prepared, &threads, &code);
    (life_at(&census, a), reasons_at(&census, a))
}

/// A store through `this` on some paths to the call only (`test edx, edx;
/// je over; store; over: call`) is not proven: unknown (`not_proven`), not
/// "stores only after the call".
#[test]
fn a_store_on_some_paths_to_the_call_is_not_proven() {
    let text = 0x20_0000u64;
    let mut b = vec![0x85, 0xd2, 0x74, 0x0a];
    b.extend(lea_rax(text + 4, 0x10_0000));
    b.extend([0x48, 0x89, 0x01]);
    b.extend([0xe8, 0, 0, 0, 0, 0xc3]);
    let (life, why) = one_function(&b, &[text + 4], text + 0x13);
    assert_eq!(life, Some("unknown"));
    assert!(why.contains(&LifecycleReason::NotProven), "{why:?}");
}

/// The thread's instruction pointer counts as running only the heads its
/// own function stores: inside a function of the same section that stores
/// none, an object a parked destructor holds is decided.
#[test]
fn the_running_function_runs_only_its_own_heads() {
    let l = lifecycle();
    let text = 0x20_0000u64;
    let mut p = l.prepared.clone();
    p.spans = vec![ImageSpan::new(text, text + 0x300, true, false)];
    p.functions
        .push(FunctionSpan::new(text + 0x200, Some(text + 0x300)));
    let a = 0x40_0000u64;
    let oa = object(l.vt);
    let s = 0x30_0000u64;
    let bytes = stack(&[l.dtor_ret, a]);
    let regions = [(a, oa.as_slice()), (s, bytes.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let t = [ThreadRoots::new(1, 8, (s, s + 0x10))
        .with_context(s, vec![0; 16])
        .with_ip(text + 0x210)];
    let census = run(&regions, &walked, &p, &t, &l.code);
    assert_eq!(
        life_at(&census, a),
        Some("in_destruction"),
        "{:?}",
        reasons_at(&census, a)
    );
}

/// Unread code is a set of ranges merged before it is searched: an
/// instruction pointer inside a range that another, earlier one overlaps
/// is unread; one in the gap between two disjoint ranges, or exactly at a
/// range's end, is not. (An instruction pointer in unread code fails the
/// certificate, `ip_not_read`.)
#[test]
fn unread_ranges_are_merged_and_half_open() {
    let quiet = 0x7f00_0000u64;
    let vt = 0x10_0000u64;
    let a = 0x40_0000u64;
    let o = instance(vt, 0x5a);
    let s = 0x30_0000u64;
    let w = stack(&[0x1234]);
    let regions = [(s, w.as_slice()), (a, o.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let ip_not_read = |unread: Vec<(u64, u64)>, ip: u64| {
        let p = Prepared {
            heads: vec![head(vt, vt, 0, 1)],
            spans: vec![ImageSpan::new(quiet, quiet + 0x1000, true, false)],
            unread_code: unread,
            ..Prepared::default()
        };
        let t = [ThreadRoots::new(1, 8, (s, s + 8))
            .with_context(s, vec![0; 16])
            .with_ip(ip)];
        let census = run(&regions, &walked, &p, &t, &OwnedMemory::new());
        reasons_at(&census, a).contains(&LifecycleReason::IpNotRead)
    };
    let q = quiet;
    assert!(
        ip_not_read(vec![(q, q + 0x100), (q + 0x10, q + 0x20)], q + 0x50),
        "overlapped"
    );
    assert!(
        !ip_not_read(vec![(q, q + 0x10), (q + 0x100, q + 0x110)], q + 0x50),
        "between"
    );
    assert!(!ip_not_read(vec![(q, q + 0x10)], q + 0x10), "at the end");
    assert!(ip_not_read(vec![(q, q + 0x10)], q + 0xf), "the last byte");
}

/// An instruction pointer exactly at a code section's end is outside it.
#[test]
fn a_code_section_is_half_open() {
    let quiet = 0x7f00_0000u64;
    let vt = 0x10_0000u64;
    let a = 0x40_0000u64;
    let o = instance(vt, 0x5a);
    let s = 0x30_0000u64;
    let w = stack(&[0x1234]);
    let regions = [(s, w.as_slice()), (a, o.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let p = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        spans: vec![ImageSpan::new(quiet, quiet + 0x1000, true, false)],
        ..Prepared::default()
    };
    let live = |ip: u64| {
        let t = [ThreadRoots::new(1, 8, (s, s + 8))
            .with_context(s, vec![0; 16])
            .with_ip(ip)];
        claims_live(&run(&regions, &walked, &p, &t, &OwnedMemory::new()), a)
    };
    assert!(live(quiet + 0xfff));
    assert!(!live(quiet + 0x1000));
}

/// A census whose lifecycle certificate holds and whose classes' chains
/// are known (so an object's class is said as its draft found it): one
/// quiet thread, its instruction pointer in a code span that stores
/// nothing.
fn certified_census(regions: &[(u64, &[u8])], walked: &DumpHeaps, mut p: Prepared) -> Census {
    let quiet = 0x7f00_0000u64;
    let s = 0x7e00_0000u64;
    p.spans
        .push(ImageSpan::new(quiet, quiet + 0x1000, true, false));
    p.spans.sort_by_key(|sp| sp.start);
    for h in &p.heads {
        p.chain_heads.entry(h.class_key).or_default().push(h.head);
    }
    for c in p.chain_heads.values_mut() {
        c.sort_unstable();
        c.dedup();
    }
    let word = stack(&[0x1234]);
    let mut all = regions.to_vec();
    all.push((s, word.as_slice()));
    all.sort_by_key(|r| r.0);
    let t = [certified(9, s, 8, 1, quiet)];
    run(&all, walked, &p, &t, &OwnedMemory::new())
}

/// Vptrs of two classes naming one start: the class with more of them
/// there is the object's (class A's two tables against B's one, B's key
/// the smaller), and the conflict keeps the object from `proven`, though
/// it is exact and live on a complete basis.
#[test]
fn the_class_with_more_vptrs_at_a_start_wins_and_the_conflict_is_kept() {
    let (a1, a2, b1) = (0x10_0200u64, 0x10_0300u64, 0x10_0100u64);
    let x = 0x30_0000u64;
    let mut bytes = vec![0u8; 0x40];
    bytes[..8].copy_from_slice(&a1.to_le_bytes());
    bytes[0x10..0x18].copy_from_slice(&a2.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&b1.to_le_bytes());
    let regions = [(x, bytes.as_slice())];
    let p = Prepared::from_heads(vec![
        head(a1, a1, 0, 2),
        head(a2, a1, 0x10, 2),
        head(b1, b1, 0x20, 1),
    ]);
    let walked = heaps(vec![block(x, 0x40, BlockState::Busy)]);
    let census = certified_census(&regions, &walked, p);
    let o = census.objects.iter().find(|o| o.start == x).unwrap();
    assert_eq!(o.class_vftable, a1, "{o:?}");
    assert_eq!(o.exactness, ClassExactness::Exact, "{o:?}");
    assert!(claims_live(&census, x), "{o:?}");
    assert_eq!(o.tier, ObjectTier::Observed, "{o:?}");
}

/// A head that does not say how many tables its class has (0) never makes
/// a class exact, even for a live object on a complete basis; one table
/// said and seen does.
#[test]
fn a_class_of_no_known_table_count_is_never_exact() {
    let vt = 0x10_0000u64;
    let a = 0x30_0000u64;
    let o = instance(vt, 0x5a);
    let regions = [(a, o.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let exactness = |tables: u16| {
        let census = certified_census(
            &regions,
            &walked,
            Prepared::from_heads(vec![head(vt, vt, 0, tables)]),
        );
        assert!(claims_live(&census, a));
        census
            .objects
            .iter()
            .find(|o| o.start == a)
            .unwrap()
            .exactness
    };
    assert_eq!(exactness(0), ClassExactness::AtLeast);
    assert_eq!(exactness(1), ClassExactness::Exact);
}

/// A pool's live slots are above the candidate tier only when a free list
/// walked from the header shows it is a pool: two-vptr slots (`object.pool`
/// and MI, two counted proofs) are observed with one, candidates without.
#[test]
fn a_walked_free_list_lifts_a_pools_live_slots() {
    let (p, q) = (0x10_0000u64, 0x10_0100u64);
    let pool = 0x60_0000u64;
    let tier_of_slot0 = |free_list: bool| {
        let mut b = vec![0u8; 0x80];
        for slot in [0x20usize, 0x40] {
            b[slot..slot + 8].copy_from_slice(&p.to_le_bytes());
            b[slot + 0x10..slot + 0x18].copy_from_slice(&q.to_le_bytes());
        }
        if free_list {
            // The header's free list: slot 0x60, which ends it.
            b[8..16].copy_from_slice(&(pool + 0x60).to_le_bytes());
        }
        let regions = [(pool, b.as_slice())];
        let prepared = Prepared::from_heads(vec![head(p, p, 0, 2), head(q, p, 0x10, 2)]);
        let walked = heaps(vec![block(pool, 0x80, BlockState::Busy)]);
        let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
        let o = census
            .objects
            .iter()
            .find(|o| o.start == pool + 0x20)
            .unwrap()
            .clone();
        assert_eq!(o.location, ObjectLocation::Pool, "{o:?}");
        o.tier
    };
    assert_eq!(tier_of_slot0(true), ObjectTier::Observed);
    assert_eq!(tier_of_slot0(false), ObjectTier::Candidate);
}

/// Objects a block holds at a uniform stride past a header word are a pool
/// only when the header is more than one word (a single word then elements
/// is the array cookie's shape, and a count that does not match is no
/// array), and only at a uniform stride: otherwise they are members.
#[test]
fn a_pool_needs_a_uniform_stride_past_a_header_of_more_than_a_word() {
    let vt = 0x10_0000u64;
    let at = 0x60_0000u64;
    let locations = |starts: &[usize], first_word: u64| {
        let mut b = vec![0u8; 0x80];
        b[..8].copy_from_slice(&first_word.to_le_bytes());
        for &s in starts {
            b[s..s + 8].copy_from_slice(&vt.to_le_bytes());
            b[s + 8] = 1;
        }
        let regions = [(at, b.as_slice())];
        let walked = heaps(vec![block(at, 0x80, BlockState::Busy)]);
        let census = run(
            &regions,
            &walked,
            &circle_prepared(vt, None),
            &[],
            &OwnedMemory::new(),
        );
        census
            .objects
            .iter()
            .map(|o| o.location)
            .collect::<Vec<_>>()
    };
    // Uniform past a two-word header: a pool.
    assert!(
        locations(&[0x20, 0x40], 0)
            .iter()
            .all(|l| *l == ObjectLocation::Pool)
    );
    // Not uniform: members.
    let l = locations(&[0x20, 0x30, 0x50], 0);
    assert!(l.iter().all(|l| *l == ObjectLocation::Embedded), "{l:?}");
    // Right past a one-word header whose count does not match: members.
    let l = locations(&[0x8, 0x18], 7);
    assert!(l.iter().all(|l| *l == ObjectLocation::Embedded), "{l:?}");
}

/// A pool block of `0x80` bytes at `at` (captured `0xa0`, zeros past it)
/// of a two-vftable class, `p` at a slot's start and `q` at `+8`: slots at
/// `0x20`, `0x40`, `0x60`. A live slot holds both; a free slot keeps `q`
/// while its first word is the free list's link (`links`). The header word
/// at `+8` names `free_head`.
fn pool_census(
    at: u64,
    live: &[u64],
    free: &[u64],
    free_head: u64,
    links: &[(u64, u64)],
) -> Census {
    let (p, q) = (0x10_0000u64, 0x10_0100u64);
    let mut b = vec![0u8; 0xa0];
    for &slot in live {
        let o = (slot - at) as usize;
        b[o..o + 8].copy_from_slice(&p.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&q.to_le_bytes());
    }
    for &slot in free {
        let o = (slot - at) as usize;
        b[o + 8..o + 16].copy_from_slice(&q.to_le_bytes());
    }
    b[8..16].copy_from_slice(&free_head.to_le_bytes());
    for &(slot, next) in links {
        let o = (slot - at) as usize;
        b[o..o + 8].copy_from_slice(&next.to_le_bytes());
    }
    let regions = [(at, b.as_slice())];
    let prepared = Prepared::from_heads(vec![head(p, p, 0, 2), head(q, p, 8, 2)]);
    let walked = heaps(vec![block(at, 0x80, BlockState::Busy)]);
    run(&regions, &walked, &prepared, &[], &OwnedMemory::new())
}

/// A free list walked from a pool's header marks stale only the slots it
/// proves free — a list on the stride, inside the block, ending in null —
/// and a live slot right after a free one stays live. A list that leaves
/// the slots (off the stride, or the slot one past the last, though the
/// dump holds a zero there) or cycles proves nothing.
#[test]
fn a_free_list_proves_only_the_slots_it_walks_to_null() {
    let at = 0x60_0000u64;
    let (s0, s1, s2) = (at + 0x20, at + 0x40, at + 0x60);
    let c = pool_census(at, &[s0, s2], &[s1], s1, &[(s1, 0)]);
    assert_eq!(state_at(&c, s1), Some("stale"), "{:?}", c.objects);
    let stale = c.objects.iter().find(|o| o.start == s1).unwrap();
    assert!(stale.proofs.contains(&ObjectProof::Pool), "{stale:?}");
    assert!(stale.proofs.contains(&ObjectProof::HeapFree), "{stale:?}");
    assert_eq!(state_at(&c, s0), Some("live"));
    assert_eq!(
        state_at(&c, s2),
        Some("live"),
        "the slot right after a free one"
    );
    for (link, what) in [
        (s1 + 0x10, "off the stride"),
        (at + 0x80, "the slot one past the last"),
        (s1, "a cycle"),
    ] {
        let c = pool_census(at, &[s0, s2], &[s1], s1, &[(s1, link)]);
        assert_eq!(state_at(&c, s1), Some("live"), "{what}: {:?}", c.objects);
    }
}

/// A `new[]` array: a count word at the user start, then `count` elements
/// of one class filling the rest of the block. Two elements make one (a
/// count of two is the least); three do; elements of two classes do not;
/// and an element start is counted from just past the count word.
#[test]
fn an_array_cookie_counts_its_elements_from_past_the_count() {
    let (vt, other) = (0x10_0000u64, 0x10_0100u64);
    let at = 0x50_0000u64;
    let locations = |count: u64, classes: &[u64], element: usize| {
        let size = 8 + element * classes.len();
        let mut b = vec![0u8; size];
        b[..8].copy_from_slice(&count.to_le_bytes());
        for (k, vt) in classes.iter().enumerate() {
            let o = 8 + k * element;
            b[o..o + 8].copy_from_slice(&vt.to_le_bytes());
            b[o + 8] = 1;
        }
        let regions = [(at, b.as_slice())];
        let walked = heaps(vec![block(at, size as u64, BlockState::Busy)]);
        let p = Prepared {
            vector_deleting_classes: vec![vt],
            ..Prepared::from_heads(vec![head(vt, vt, 0, 1), head(other, other, 0, 1)])
        };
        let census = run(&regions, &walked, &p, &[], &OwnedMemory::new());
        census
            .objects
            .iter()
            .map(|o| (o.start - at, o.location))
            .collect::<Vec<_>>()
    };
    let array = ObjectLocation::Array;
    assert_eq!(
        locations(2, &[vt, vt], 0x10),
        vec![(8, array), (0x18, array)]
    );
    assert_eq!(
        locations(3, &[vt, vt, vt], 0x18),
        vec![(8, array), (0x20, array), (0x38, array)]
    );
    let mixed = locations(2, &[vt, other], 0x10);
    assert!(mixed.iter().all(|&(_, l)| l != array), "{mixed:?}");
}

/// A pool's header is read over the captured ranges: a gap before it (a
/// block whose first pages the dump lacks) is hopped for one word of the
/// budget, not read word by word — a gap of more words than the whole
/// header budget still leaves the pool found.
#[test]
fn a_pool_header_past_a_gap_is_reached_by_a_hop() {
    let vt = 0x10_0000u64;
    let user = 0x1_0000_0000u64;
    // The gap: 2^23 words (64 MiB) the dump does not hold.
    let held = user + (8 << 23);
    let mut b = vec![0u8; 0x80];
    for slot in [0x20usize, 0x40] {
        b[slot..slot + 8].copy_from_slice(&vt.to_le_bytes());
        b[slot + 8] = 1;
    }
    let regions = [(held, b.as_slice())];
    let size = (held - user) + 0x80;
    let walked = heaps(vec![block(user, size, BlockState::Busy)]);
    let census = run(
        &regions,
        &walked,
        &circle_prepared(vt, None),
        &[],
        &OwnedMemory::new(),
    );
    let pools = census
        .objects
        .iter()
        .filter(|o| o.location == ObjectLocation::Pool)
        .count();
    assert_eq!(pools, 2, "{:?} {:?}", census.objects, census.refusals);
}

/// A header word that straddles two captured ranges is no word (no range
/// holds it whole) and the read goes on with the next one: the free list's
/// head right after it is still read.
#[test]
fn a_pool_header_word_straddling_two_ranges_is_skipped_not_the_rest() {
    let (p, q) = (0x10_0000u64, 0x10_0100u64);
    let at = 0x60_0000u64;
    let (s0, s1, s2) = (at + 0x20, at + 0x40, at + 0x60);
    let mut b = [0u8; 0x80];
    for slot in [s0, s2] {
        let o = (slot - at) as usize;
        b[o..o + 8].copy_from_slice(&p.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&q.to_le_bytes());
    }
    let o = (s1 - at) as usize;
    b[o + 8..o + 16].copy_from_slice(&q.to_le_bytes());
    // The free list's head at +0x10; the word at +8 straddles the split.
    b[0x10..0x18].copy_from_slice(&s1.to_le_bytes());
    let regions = [(at, &b[..0xc]), (at + 0xc, &b[0xc..])];
    let prepared = Prepared::from_heads(vec![head(p, p, 0, 2), head(q, p, 8, 2)]);
    let walked = heaps(vec![block(at, 0x80, BlockState::Busy)]);
    let c = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    assert_eq!(state_at(&c, s1), Some("stale"), "{:?}", c.objects);
    assert_eq!(state_at(&c, s0), Some("live"));
}

/// The decoy rule withholds only a live heap object of one vptr: a
/// zero-tailed object with two vptrs, or a live pool slot, beside a real
/// instance's non-zero tail, is reported.
#[test]
fn the_decoy_rule_withholds_only_a_one_vptr_live_heap_object() {
    let (p, q) = (0x10_0000u64, 0x10_0100u64);
    let global = 0x20_0000u64;
    // A real instance in a module's data, its tail non-zero.
    let mut g = vec![0u8; 0x30];
    g[..8].copy_from_slice(&p.to_le_bytes());
    g[8] = 0x5a;
    g[0x10..0x18].copy_from_slice(&q.to_le_bytes());
    g[0x18] = 0x5a;
    // Two vptrs, zero tails.
    let mi = 0x30_0000u64;
    let mut m = vec![0u8; 0x30];
    m[..8].copy_from_slice(&p.to_le_bytes());
    m[0x10..0x18].copy_from_slice(&q.to_le_bytes());
    let regions = [(global, g.as_slice()), (mi, m.as_slice())];
    let prepared = Prepared {
        heads: vec![head(p, p, 0, 2), head(q, p, 0x10, 2)],
        spans: vec![ImageSpan::new(global, global + 0x1000, false, true)],
        ..Prepared::default()
    };
    let walked = heaps(vec![block(mi, 0x30, BlockState::Busy)]);
    let census = run(&regions, &walked, &prepared, &[], &OwnedMemory::new());
    assert_eq!(state_at(&census, mi), Some("live"), "two vptrs");
    // A live pool slot of one vptr with a zero tail.
    let vt = 0x10_0000u64;
    let g1 = instance(vt, 0x5a);
    let pool = 0x60_0000u64;
    let mut b = vec![0u8; 0x80];
    for slot in [0x20usize, 0x40] {
        b[slot..slot + 8].copy_from_slice(&vt.to_le_bytes());
    }
    let regions = [(global, g1.as_slice()), (pool, b.as_slice())];
    let walked = heaps(vec![block(pool, 0x80, BlockState::Busy)]);
    let census = run(
        &regions,
        &walked,
        &circle_prepared(vt, Some((global, false))),
        &[],
        &OwnedMemory::new(),
    );
    assert_eq!(
        state_at(&census, pool + 0x20),
        Some("live"),
        "{:?}",
        census.objects
    );
}

/// A bounded stack's object is held to no lower tier than its evidence:
/// an exact two-vptr object there is proven.
#[test]
fn a_bounded_stack_object_can_be_proven() {
    let (p, q) = (0x10_0000u64, 0x10_0100u64);
    let s = 0x30_0000u64;
    let mut b = vec![0u8; 0x30];
    b[..8].copy_from_slice(&p.to_le_bytes());
    b[8] = 1;
    b[0x10..0x18].copy_from_slice(&q.to_le_bytes());
    b[0x18] = 1;
    let regions = [(s, b.as_slice())];
    let quiet = 0x7f00_0000u64;
    let prepared = Prepared {
        heads: vec![head(p, p, 0, 2), head(q, p, 0x10, 2)],
        spans: vec![ImageSpan::new(quiet, quiet + 0x1000, true, false)],
        chain_heads: BTreeMap::from([(p, vec![p, q])]),
        ..Prepared::default()
    };
    let t = [certified(1, s, 8, 6, quiet)];
    let census = run(&regions, &heaps(vec![]), &prepared, &t, &OwnedMemory::new());
    let o = census.objects.iter().find(|o| o.start == s).unwrap();
    assert_eq!(o.tier, ObjectTier::Proven, "{o:?}");
}

/// The reach test's budget charges a hop over a gap one word: four
/// four-byte islands 0x100 apart cost four reads and three hops — short at
/// six, whole at seven.
#[test]
fn a_hop_in_the_reach_test_costs_one_word() {
    let base = 0x5000_0000u64;
    let word = 0x41u32.to_le_bytes().to_vec();
    let islands: Vec<u64> = (0..4).map(|i| base + i * 0x100).collect();
    let regions: Vec<(u64, &[u8])> = islands.iter().map(|&a| (a, word.as_slice())).collect();
    let mem = Mem { regions: &regions };
    let starts = HashSet::new();
    let range = [(base, base + 0x400)];
    let (_, short) = pointers_in_under(&mem, &range, &starts, 6, &never()).unwrap();
    assert!(short, "seven words of work in a budget of six");
    let (_, short) = pointers_in_under(&mem, &range, &starts, 7, &never()).unwrap();
    assert!(!short, "seven words of work in a budget of seven");
}

/// A module at 0x50_0000 with a `.text` (RVA 0x1000) and an `.rdata` (RVA
/// 0x2000), and its types as the RTTI recovery would give them: `Base`
/// (one vftable, VB) and `Derived : Base` (VD0 at offset 0, VD1 at 0x10,
/// and an ambiguous copy VDX the census must not count). The code: a
/// constructor storing VD0 and VD1 through `this`; Base's scalar deleting
/// destructor (in VB's slot) storing VB, then `if (flags & 1) delete`.
struct PrepareFixture {
    types: crate::rtti::TypeInfo,
    code: OwnedMemory,
    base: u64,
    vb: u64,
    vd0: u64,
    vd1: u64,
    vdx: u64,
    ctor: u64,
    dtor: u64,
}

fn prepare_fixture() -> PrepareFixture {
    use crate::diagnostics::Diagnostics;
    use crate::rtti::{
        Abi, BaseOffset, BaseRef, Class, ClassHierarchy, ClassId, HierarchyStatus, MsvcHeader,
        Slot, SlotKind, SymbolSource, TypeDescriptorId, TypeInfo, VTable, VTableEnd, VTableHeader,
        VTableId, VTableKind,
    };
    let base = 0x50_0000u64;
    let (vb, vd0, vd1, vdx) = (base + 0x2000, base + 0x2100, base + 0x2200, base + 0x2300);
    let (ctor, dtor, other) = (base + 0x1000, base + 0x1100, base + 0x1200);
    let mut image = vec![0xccu8; 0x3000];
    image[..0x400].fill(0);
    image[0] = b'M';
    image[1] = b'Z';
    image[0x3c] = 0x40;
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    image[0x46] = 2;
    image[0x54] = 0xe0;
    let table = 0x40 + 0x18 + 0xe0;
    let rows: [(&[u8], u32, u32, u32); 2] = [
        (b".text", 0x1000, 0x1000, 0x6000_0020),
        (b".rdata", 0x2000, 0x1000, 0x4000_0040),
    ];
    for (i, (name, rva, size, chars)) in rows.into_iter().enumerate() {
        let row = table + i * 40;
        image[row..row + name.len()].copy_from_slice(name);
        image[row + 8..row + 12].copy_from_slice(&size.to_le_bytes());
        image[row + 12..row + 16].copy_from_slice(&rva.to_le_bytes());
        image[row + 36..row + 40].copy_from_slice(&chars.to_le_bytes());
    }
    let put = |image: &mut Vec<u8>, at: u64, bytes: &[u8]| {
        let o = (at - base) as usize;
        image[o..o + bytes.len()].copy_from_slice(bytes);
    };
    // ctor: lea rax, [vd0]; mov [rcx], rax; lea rax, [vd1]; mov [rcx+10h], rax; ret
    let mut c = lea_rax(ctor, vd0).to_vec();
    c.extend([0x48, 0x89, 0x01]);
    c.extend(lea_rax(ctor + 10, vd1));
    c.extend([0x48, 0x89, 0x41, 0x10, 0xc3]);
    put(&mut image, ctor, &c);
    // dtor: lea rax, [vb]; mov [rcx], rax; test dl, 1; je +10; mov edx, 18h;
    // call other; ret
    let mut d = lea_rax(dtor, vb).to_vec();
    d.extend([
        0x48, 0x89, 0x01, 0xf6, 0xc2, 0x01, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8,
    ]);
    let call_end = dtor + d.len() as u64 + 4;
    d.extend(((other as i64 - call_end as i64) as i32).to_le_bytes());
    d.push(0xc3);
    put(&mut image, dtor, &d);
    put(&mut image, other, &[0xc3]);
    let code = code_at(base, &image);

    let vtable = |id: u32, va: u64, class: u32, offset: i64, kind: VTableKind, slot: u64| VTable {
        id: VTableId(id),
        va,
        abi: Abi::Msvc,
        class: Some(ClassId(class)),
        for_base: None,
        subobject_offset: offset,
        constructor_displacement: None,
        kind,
        slots: vec![Slot {
            va: slot,
            kind: SlotKind::FunctionEntry,
            symbol: None,
        }],
        ended_by: VTableEnd::SectionEnd,
        header: VTableHeader::Msvc(MsvcHeader {
            col_va: va - 8,
            signature: 1,
            offset: offset as u32,
            cd_offset: 0,
            type_descriptor_va: 0,
            class_hierarchy_descriptor_va: 0,
        }),
        symbol: None,
        symbol_source: SymbolSource::None,
        symbol_va: va,
        demangled: None,
        section: ".rdata".into(),
    };
    let vtables = vec![
        vtable(0, vb, 0, 0, VTableKind::Complete, dtor),
        vtable(1, vd0, 1, 0, VTableKind::Complete, other),
        vtable(2, vd1, 1, 0x10, VTableKind::Complete, other),
        vtable(3, vdx, 1, 0, VTableKind::Ambiguous, dtor),
    ];
    let base_of_derived = BaseRef {
        base: ClassId(0),
        offset: BaseOffset::Fixed(0),
        is_virtual: false,
        is_public: Some(true),
        is_ambiguous: false,
        is_visible: true,
        priv_or_prot_in_complete_object: false,
        virtual_base_of_contained_object: false,
        raw_attributes: 0,
        depth: 1,
        descriptor_va: None,
    };
    let class = |id: u32, bases: Vec<BaseRef>, own: Vec<VTableId>| Class {
        id: ClassId(id),
        abi: Abi::Msvc,
        name: format!("C{id}"),
        raw_name: format!(".?AVC{id}@@"),
        type_descriptor: TypeDescriptorId(0),
        type_descriptor_va: 0,
        bases,
        is_multiple_inheritance: false,
        is_virtual_inheritance: false,
        is_ambiguous_hierarchy: false,
        is_diamond: false,
        has_repeated_base: false,
        raw_hierarchy_flags: Some(0),
        hierarchy_status: HierarchyStatus::Complete,
        vtables: own,
        rtti_objects: Vec::new(),
    };
    let classes = vec![
        class(0, Vec::new(), vec![VTableId(0)]),
        class(
            1,
            vec![base_of_derived.clone()],
            vec![VTableId(1), VTableId(2), VTableId(3)],
        ),
    ];
    let hierarchy = ClassHierarchy::build(&classes, vec![Vec::new(), vec![base_of_derived]]);
    let types = TypeInfo {
        image_base: base,
        is_64_bit: true,
        classes,
        vtables,
        type_descriptors: Vec::new(),
        vtts: Vec::new(),
        hierarchy,
        abi_seen: vec![Abi::Msvc],
        sections_scanned: Vec::new(),
        rttiless: Vec::new(),
        diagnostics: Diagnostics::new(),
    };
    PrepareFixture {
        types,
        code,
        base,
        vb,
        vd0,
        vd1,
        vdx,
        ctor,
        dtor,
    }
}

/// K2 mutation sweep: `prepare` from recovered types — never exercised by
/// a unit test before (the census tests hand in a `Prepared`). The heads
/// are the complete vftables only, each named by its class's first table,
/// with its offset, its class's table count and its first slot; a class's
/// chain holds its bases' heads; the sections come from the headers; the
/// functions are sorted and their duplicates dropped; the stores are found
/// in the code; a deleting destructor in a vftable's slot seeds the walk.
#[test]
fn prepare_lifts_heads_chains_sections_stores_and_seeds_from_types() {
    let f = prepare_fixture();
    let functions = [
        FunctionSpan::new(f.dtor, Some(f.dtor + 0x40)),
        FunctionSpan::new(f.ctor, Some(f.ctor + 0x40)),
        FunctionSpan::new(f.dtor, Some(f.dtor + 0x40)),
    ];
    let images = [ImageTypes::new(f.base, 0x3000, &f.types).with_functions(&functions)];
    let p = super::super::prepare(&images, &f.code);
    let heads: Vec<(u64, u64, i64, u16, u8)> = p
        .heads
        .iter()
        .map(|h| (h.head, h.class_key, h.offset, h.class_tables, h.width))
        .collect();
    assert_eq!(
        heads,
        vec![
            (f.vb, f.vb, 0, 1, 8),
            (f.vd0, f.vd0, 0, 2, 8),
            (f.vd1, f.vd0, 0x10, 2, 8),
        ],
        "the complete vftables only, {:#x} left out",
        f.vdx
    );
    assert_eq!(p.heads[0].slot0, f.dtor);
    assert_eq!(
        p.chain_heads,
        BTreeMap::from([(f.vb, vec![f.vb]), (f.vd0, vec![f.vb, f.vd0, f.vd1])])
    );
    let spans: Vec<(u64, u64, bool)> = p
        .spans
        .iter()
        .map(|s| (s.start, s.end, s.executable))
        .collect();
    assert_eq!(
        spans,
        vec![
            (f.base + 0x1000, f.base + 0x2000, true),
            (f.base + 0x2000, f.base + 0x3000, false)
        ]
    );
    let starts: Vec<u64> = p.functions.iter().map(|g| g.start).collect();
    assert_eq!(starts, vec![f.ctor, f.dtor]);
    let stores: Vec<(u64, u64)> = p.stores.iter().map(|s| (s.at, s.head)).collect();
    assert_eq!(
        stores,
        vec![(f.ctor, f.vd0), (f.ctor + 10, f.vd1), (f.dtor, f.vb)]
    );
    assert_eq!(p.destructors, vec![f.dtor]);
    assert_eq!(p.seeded_classes, vec![f.vb]);
    // The seed search's steps, as spent: two windows read and a few
    // instructions for the one slot — not none, not the whole budget.
    assert!((100..10_000).contains(&p.seed_steps), "{}", p.seed_steps);
    assert!(p.is_destructor(f.dtor));
    assert!(!p.is_destructor(f.ctor));
}

/// `function_of` answers only for an address inside an executable section,
/// half-open: not at its end, not in a data section.
#[test]
fn function_of_is_asked_inside_an_executable_section_only() {
    let f = prepare_fixture();
    let functions = [FunctionSpan::new(f.ctor, None)];
    let images = [ImageTypes::new(f.base, 0x3000, &f.types).with_functions(&functions)];
    let p = super::super::prepare(&images, &f.code);
    assert_eq!(p.function_of(f.ctor + 4), Some(f.ctor));
    assert_eq!(p.function_of(f.base + 0x1fff), Some(f.ctor));
    assert_eq!(p.function_of(f.base + 0x2000), None, "the section's end");
    assert_eq!(p.function_of(f.base + 0x2010), None, "a data section");
    assert_eq!(p.function_of(f.base + 0xfff), None, "below the section");
}

/// K2 mutation sweep: what `imports_a_head` establishes and what it does
/// not. A PE32 module's IAT is read in 4-byte slots; a DOS header without
/// its `MZ` is no module; an IAT entry half zero is no IAT (and with an
/// import directory present that is not established); an import directory
/// half zero is no import directory.
#[test]
fn imports_a_head_reads_pe32_and_half_zero_directories() {
    let base = 0x60_0000u64;
    let ask = |m: &OwnedMemory, heads: &HashSet<(u8, u64)>| {
        let mut left = 100;
        super::super::prepare::imports_a_head(base, 0x1000, m, heads, &mut left)
    };
    let image = |magic: u16, import: (u32, u32), iat: (u32, u32), slot: u64| {
        let mut img = vec![0u8; 0x1000];
        img[0] = b'M';
        img[1] = b'Z';
        img[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        img[0x40..0x44].copy_from_slice(b"PE\0\0");
        let opt = 0x58usize;
        img[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        let dirs = if magic == 0x10b { 96 } else { 112 };
        img[opt + dirs - 4..opt + dirs].copy_from_slice(&16u32.to_le_bytes());
        let dir = |k: usize| opt + dirs + 8 * k;
        img[dir(1)..dir(1) + 4].copy_from_slice(&import.0.to_le_bytes());
        img[dir(1) + 4..dir(1) + 8].copy_from_slice(&import.1.to_le_bytes());
        img[dir(12)..dir(12) + 4].copy_from_slice(&iat.0.to_le_bytes());
        img[dir(12) + 4..dir(12) + 8].copy_from_slice(&iat.1.to_le_bytes());
        img[0x200..0x208].copy_from_slice(&slot.to_le_bytes());
        img
    };
    let vt = 0x10_0000u64;
    let h4 = HashSet::from([(4u8, vt)]);
    let h8 = HashSet::from([(8u8, vt)]);
    // PE32: a 4-byte slot holding the head.
    let m = code_at(base, &image(0x10b, (0x300, 0x28), (0x200, 8), vt));
    assert_eq!(ask(&m, &h4), Some(true));
    // No `MZ`.
    let mut img = image(0x20b, (0x300, 0x28), (0x200, 16), vt);
    img[0] = 0;
    assert_eq!(ask(&code_at(base, &img), &h8), None);
    // An IAT entry with no size, imports present: not established.
    let m = code_at(base, &image(0x20b, (0x300, 0x28), (0x200, 0), vt));
    assert_eq!(ask(&m, &h8), None);
    // An IAT entry with no address, no imports: none.
    let m = code_at(base, &image(0x20b, (0, 0), (0, 16), vt));
    assert_eq!(ask(&m, &h8), Some(false));
    // No IAT, an import entry with no size: not established either.
    let m = code_at(base, &image(0x20b, (0x300, 0), (0, 0), vt));
    assert_eq!(ask(&m, &h8), None);
}

/// K2 mutation sweep: a function map's functions as the census's spans —
/// each with its measured extent, owned by itself.
#[test]
fn function_spans_carry_each_functions_measured_extent() {
    use crate::function_map::FunctionMap;
    use crate::function_map::test_image::{self, CODE, RDATA};
    let code = vec![0xc3u8; 0x40];
    let mut unwind = vec![0u8; 0x10];
    unwind[..4].copy_from_slice(&[1, 0, 0, 0]);
    let pdata = test_image::pdata(&[(0x1000, 0x1010, 0x2000), (0x1020, 0x1030, 0x2000)]);
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".xdata", 0x2000, RDATA, unwind),
            (".pdata", 0x3000, RDATA, pdata.clone()),
        ],
        &[(3, 0x3000, pdata.len() as u32)],
        0,
    );
    let map = FunctionMap::of(&image, None);
    let base = map.base();
    let spans = super::super::function_spans(&map);
    for (start, end) in [(0x1000u64, 0x1010u64), (0x1020, 0x1030)] {
        assert!(
            spans.contains(&FunctionSpan {
                start: base + start,
                end: Some(base + end),
                owner: base + start,
            }),
            "{spans:?}"
        );
    }
}

/// On a map whose frame needs its caller's targets, a short target list
/// for a ceiling caps the stack there — the frames outside it are not
/// analysed, and an object only they could decide is `capped`; it is not an
/// uncertain boundary past which a measured destructor's frame decides.
#[test]
fn a_frame_needing_targets_cut_short_by_a_ceiling_caps_the_stack() {
    let l = lifecycle();
    let text = 0x20_0000u64;
    let mut p = l.prepared.clone();
    p.spans = vec![ImageSpan::new(text, text + 0x300, true, false)];
    // A function the map holds a start of alone, with a call: its return
    // address needs the targets of the frames outside it.
    let g = text + 0x200;
    p.functions.push(FunctionSpan::new(g, None));
    let mut code = l.code;
    code.write(g, &[0xe8, 0, 0, 0, 0, 0xc3]).unwrap();
    let a = 0x40_0000u64;
    let three = super::super::Ceilings {
        code_addresses: 3,
        frame_entries: u64::MAX,
    };
    // [g's return, the destructor's return, the object, the constructor's
    // return, a fourth code word: past the ceiling].
    let other = text + 0x50;
    let words = [g + 5, l.dtor_ret, a, l.ctor_ret, other];
    let j = judged_under(&words, 8, l.vt, a, &p, &code, three);
    let why = reasons_of(&j);
    assert!(why.contains(&LifecycleReason::Capped), "{why:?}");
    assert!(!why.contains(&LifecycleReason::UnreadFrame), "{why:?}");
}

/// On x64 a pointer in the home space just past a return address belongs
/// to the frame below that return address: a holder 0x18 above the
/// destructor's return address, inside its 40 bytes, is the constructor's
/// frame's (the frame below it).
#[test]
fn a_holder_in_the_x64_home_space_is_the_inner_frames() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let j = judged_under(
        &[l.ctor_ret, 0, 0, l.dtor_ret, 0, 0, a],
        8,
        l.vt,
        a,
        &l.prepared,
        &l.code,
        Default::default(),
    );
    assert!(matches!(j, Judged::Construction), "{:?}", reasons_of(&j));
}

/// On a stack read whole for want of a stack pointer, a ceiling alone —
/// no frame deciding, nothing uncertain — leaves an object it holds
/// unknown (`unbounded`).
#[test]
fn a_capped_unbounded_stack_leaves_its_objects_unknown() {
    let l = lifecycle();
    let a = 0x40_0000u64;
    let one = super::super::Ceilings {
        code_addresses: 1,
        frame_entries: u64::MAX,
    };
    BOUNDED.with(|b| b.set(false));
    let j = judged_under(
        &[l.ctor_not_ret, a, l.dtor_ret],
        8,
        l.vt,
        a,
        &l.prepared,
        &l.code,
        one,
    );
    BOUNDED.with(|b| b.set(true));
    let why = reasons_of(&j);
    assert!(why.contains(&LifecycleReason::Unbounded), "{why:?}");
}

/// Code the census did not read may store any head: an object of a class
/// no read code stores, held by a frame whose return address lies in unread
/// code, is not judged free of its lifecycle (`unread_frame`).
#[test]
fn unread_code_may_store_a_head_no_read_code_stores() {
    let vt = 0x10_0000u64;
    let unread = 0x6000_0000u64;
    let a = 0x40_0000u64;
    let o = instance(vt, 0x5a);
    let s = 0x30_0000u64;
    let words = stack(&[unread + 0x10, a]);
    let regions = [(s, words.as_slice()), (a, o.as_slice())];
    let walked = heaps(vec![block(a, 0x20, BlockState::Busy)]);
    let p = Prepared {
        heads: vec![head(vt, vt, 0, 1)],
        unread_code: vec![(unread, unread + 0x1000)],
        ..Prepared::default()
    };
    let t = [ThreadRoots::new(1, 8, (s, s + 0x10)).with_context(s, vec![])];
    let census = run(&regions, &walked, &p, &t, &OwnedMemory::new());
    let why = reasons_at(&census, a);
    assert!(why.contains(&LifecycleReason::UnreadFrame), "{why:?}");
}
