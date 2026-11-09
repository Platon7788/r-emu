//! Task FACADE4 (VectRE R19′ and R20): `rdex::facts::frame_facts` and
//! `rdex::facts::mapped_sections` on hand-built fixtures, through the facade
//! only — the way VectRE calls them.
//!
//! Each fact is held two ways: to the value the fixture's prologue means,
//! written out here, and to rdex's own unwinder over the same bytes
//! (`frame_check::against_virtual_unwind`). Every refusal code either door
//! gives has a fixture that reaches it, synthetic only: a chain cycle, a
//! chain past the depth cap, codes past the count, a spare code, an epilog
//! op in version 1, an `UNWIND_INFO` truncated at the end of mapped memory,
//! section headers running off the mapped header page.

mod frame_check;

use rdex::facts::{
    Epilogs, FrameFacts, FrameFactsError, HandlerKind, MAX_CHAIN_DEPTH, MappedSectionsError,
    MemoryTrait, PeRuntimeFunction, Permission, SaveHow, UnwindInfoError, UnwindInfoPart,
    frame_facts, frame_facts_resolving, mapped_sections, read_unwind_info, read_unwind_info_typed,
};
use remu64::memory::OwnedMemory;

use frame_check::Verdict;

const BASE: u64 = 0x1_8000_0000;
const IMAGE_SIZE: usize = 0x1_0000;
const STACK_LOW: u64 = 0x7_0000_0000;
const STACK_SIZE: usize = 0x10_0000;
const ENTRY_RSP: u64 = STACK_LOW + STACK_SIZE as u64 - 0x1000;
const STACK: frame_check::Stack = frame_check::Stack {
    low: STACK_LOW,
    high: STACK_LOW + STACK_SIZE as u64,
    entry: ENTRY_RSP,
};

const RAX: u8 = 0;
const RBX: u8 = 3;
const RBP: u8 = 5;
const RSI: u8 = 6;
const RDI: u8 = 7;

/// An image of `nop`s at [`BASE`] and the counting-pattern stack.
fn memory() -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(
            BASE,
            IMAGE_SIZE,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();
    memory.write(BASE, &vec![0x90u8; IMAGE_SIZE]).unwrap();
    memory
        .map(STACK_LOW, STACK_SIZE, Permission::READ | Permission::WRITE)
        .unwrap();
    memory
        .write(
            STACK_LOW,
            &frame_check::counting_pattern(STACK_LOW, STACK_SIZE),
        )
        .unwrap();
    memory
}

fn put(memory: &mut OwnedMemory, rva: u32, bytes: &[u8]) {
    memory.write(BASE + u64::from(rva), bytes).unwrap();
}

/// One unwind-code slot.
fn slot(offset: u8, op: u8, info: u8) -> u16 {
    u16::from(offset) | (u16::from(op | (info << 4)) << 8)
}

fn push(offset: u8, register: u8) -> Vec<u16> {
    vec![slot(offset, 0, register)]
}
fn alloc_small(offset: u8, size: u32) -> Vec<u16> {
    vec![slot(offset, 2, ((size - 8) / 8) as u8)]
}
fn alloc_large(offset: u8, size: u32) -> Vec<u16> {
    vec![slot(offset, 1, 1), size as u16, (size >> 16) as u16]
}
fn set_fpreg(offset: u8) -> Vec<u16> {
    vec![slot(offset, 3, 0)]
}
fn save_nonvol(offset: u8, register: u8, displacement: u32) -> Vec<u16> {
    vec![slot(offset, 4, register), (displacement / 8) as u16]
}
fn save_nonvol_far(offset: u8, register: u8, displacement: u32) -> Vec<u16> {
    vec![
        slot(offset, 5, register),
        displacement as u16,
        (displacement >> 16) as u16,
    ]
}
fn save_xmm(offset: u8, register: u8, displacement: u32) -> Vec<u16> {
    vec![slot(offset, 8, register), (displacement / 16) as u16]
}
fn machframe(offset: u8, error_code: bool) -> Vec<u16> {
    vec![slot(offset, 10, u8::from(error_code))]
}

/// An `UNWIND_INFO`: the header, the slots (padded to even), the trailer.
fn info(
    version: u8,
    flags: u8,
    size_of_prolog: u8,
    frame: (u8, u8),
    codes: &[Vec<u16>],
    trailer: &[u8],
) -> Vec<u8> {
    let slots: Vec<u16> = codes.iter().flatten().copied().collect();
    let mut bytes = vec![
        version | (flags << 3),
        size_of_prolog,
        slots.len() as u8,
        frame.0 | (frame.1 << 4),
    ];
    for slot in &slots {
        bytes.extend_from_slice(&slot.to_le_bytes());
    }
    if slots.len() % 2 == 1 {
        bytes.extend_from_slice(&[0, 0]);
    }
    bytes.extend_from_slice(trailer);
    bytes
}

fn entry(begin: u32, end: u32, unwind_info: u32) -> PeRuntimeFunction {
    PeRuntimeFunction {
        begin,
        end,
        unwind_info,
    }
}

fn entry_bytes(entry: &PeRuntimeFunction) -> Vec<u8> {
    [entry.begin, entry.end, entry.unwind_info]
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect()
}

/// `__GSHandlerCheck`'s body as cl.exe 14.44 to 14.52 emit it (the shape
/// table of `rdex::pe_exception`), the `call` displacement zero.
const GS_HANDLER_CHECK: &[u8] = &[
    0x48, 0x83, 0xEC, 0x28, 0x4D, 0x8B, 0x41, 0x38, 0x48, 0x8B, 0xCA, 0x49, 0x8B, 0xD1, 0xE8, 0, 0,
    0, 0, 0xB8, 0x01, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3,
];

const UNW_FLAG_EHANDLER: u8 = 1;
const UNW_FLAG_UHANDLER: u8 = 2;
const UNW_FLAG_CHAININFO: u8 = 4;

/// The facts of `function`, held to rdex's unwinder over the same bytes.
fn facts_agreeing(memory: &OwnedMemory, function: &PeRuntimeFunction) -> FrameFacts {
    let facts = frame_facts(memory, BASE, function).expect("the fixture's facts");
    let verdict = frame_check::against_virtual_unwind(memory, BASE, &facts, &STACK);
    assert_eq!(verdict, Verdict::Agrees, "{facts:#?}");
    facts
}

fn slots_of(saved: &[rdex::facts::SavedRegister]) -> Vec<(u8, i64, SaveHow)> {
    saved
        .iter()
        .map(|saved| (saved.register, saved.slot, saved.how))
        .collect()
}

/// The canonical prologue: `push rbp; push rbx; sub rsp, 0x20; lea rbp,
/// [rsp + 0x10]; mov [rsp + 0x18], rsi; movaps [rsp], xmm6`.
fn canonical(memory: &mut OwnedMemory) -> PeRuntimeFunction {
    put(
        memory,
        0x3000,
        &info(
            1,
            0,
            21,
            (RBP, 1),
            &[
                save_xmm(21, 6, 0),
                save_nonvol(16, RSI, 0x18),
                set_fpreg(11),
                alloc_small(6, 0x20),
                push(2, RBX),
                push(1, RBP),
            ],
            &[],
        ),
    );
    entry(0x1000, 0x1080, 0x3000)
}

#[test]
fn the_canonical_frame_states_every_save_with_its_slot() {
    let mut memory = memory();
    let function = canonical(&mut memory);
    let facts = facts_agreeing(&memory, &function);
    assert_eq!(facts.version, 1);
    assert_eq!(facts.size_of_prolog, 21);
    assert_eq!(facts.chain.len(), 1);
    assert_eq!(
        slots_of(&facts.saved_integers),
        [
            (RBP, -8, SaveHow::Push),
            (RBX, -16, SaveHow::Push),
            (RSI, -24, SaveHow::Move { displacement: 0x18 }),
        ]
    );
    assert_eq!(
        slots_of(&facts.saved_xmm),
        [(6, -48, SaveHow::Move { displacement: 0 })]
    );
    let frame = facts.frame.expect("a frame register");
    assert_eq!((frame.register, frame.offset, frame.value), (RBP, 16, -32));
    assert_eq!(facts.establisher_frame, -48);
    assert_eq!(facts.stack_allocation, 48);
    assert_eq!(facts.epilogs, Epilogs::NotApplicable);
    assert_eq!(facts.handler, None);
    assert_eq!(facts.machine_frame, None);
    assert_eq!(facts.integer_slot(RSI), Some(-24));
    assert_eq!(facts.integer_slot(RDI), None);
}

#[test]
fn the_far_forms_and_a_large_allocation_are_read_in_bytes() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            0,
            20,
            (0, 0),
            &[
                save_nonvol_far(20, RDI, 0x1_0008),
                alloc_large(10, 0x2_0000),
                push(1, RBX),
            ],
            &[],
        ),
    );
    let facts = facts_agreeing(&memory, &entry(0x1000, 0x1080, 0x3000));
    assert_eq!(facts.stack_allocation, 0x2_0008);
    assert_eq!(facts.establisher_frame, -0x2_0008);
    assert_eq!(
        slots_of(&facts.saved_integers),
        [
            (RBX, -8, SaveHow::Push),
            (
                RDI,
                -0x2_0008 + 0x1_0008,
                SaveHow::Move {
                    displacement: 0x1_0008
                }
            ),
        ]
    );
}

/// The host gives no pointer for a `UWOP_SAVE_NONVOL_FAR`
/// (`virtual_unwind_host_oracle.rs` measures it), so the frame facts oracle
/// judges that register by value. This holds the judging itself: a right
/// value agrees, a wrong one does not, on and off the 8-byte grid, and the
/// pass goes to a far save only.
#[test]
fn a_far_save_with_no_pointer_is_judged_by_its_value_and_a_near_save_is_not() {
    for displacement in [0x1_0008, 0x1_000b] {
        let mut memory = memory();
        put(
            &mut memory,
            0x3000,
            &info(
                1,
                0,
                20,
                (0, 0),
                &[
                    save_nonvol_far(20, RDI, displacement),
                    alloc_large(10, 0x2_0000),
                    push(1, RBX),
                ],
                &[],
            ),
        );
        let facts = facts_agreeing(&memory, &entry(0x1000, 0x1080, 0x3000));
        let probe = frame_check::probe(&memory, BASE, &facts, &STACK).unwrap();
        let unwound = rdex::facts::virtual_unwind(
            &memory,
            BASE,
            probe.pc,
            &facts.resolved,
            &probe.context,
            rdex::facts::HandlerType::None,
        )
        .unwrap();
        let far = frame_check::far_integer_saves(&memory, BASE, &facts);
        assert_eq!(far, [RDI]);

        // What the host answers: the value restored, the pointer not written.
        let mut host = unwound.restored_from.clone();
        host.integer[usize::from(RDI)] = None;
        let judge = |pointers: &rdex::facts::ContextPointers, gpr: &[u64; 16]| {
            frame_check::compare(&facts, &probe, pointers, gpr, unwound.context.rip)
        };
        let (filled, judged) = frame_check::far_saves_by_value(&facts, &probe, &host, &far);
        assert_eq!(judged, 1);
        assert_eq!(judge(&filled, &unwound.context.gpr), Verdict::Agrees);

        // The wrong value at the right slot is a disagreement.
        let mut wrong = unwound.context.gpr;
        wrong[usize::from(RDI)] ^= 8;
        assert!(
            matches!(judge(&filled, &wrong), Verdict::Disagrees(why) if why.contains("register 7")),
            "displacement {displacement:#x}"
        );

        // With no far save named, the empty pointer is a disagreement, and
        // a pointer the host did write is left as it is.
        let (not_far, judged) = frame_check::far_saves_by_value(&facts, &probe, &host, &[]);
        assert_eq!(judged, 0);
        assert!(
            matches!(judge(&not_far, &unwound.context.gpr), Verdict::Disagrees(why) if why.contains("register 7")),
            "displacement {displacement:#x}"
        );
        let (kept, judged) =
            frame_check::far_saves_by_value(&facts, &probe, &unwound.restored_from, &far);
        assert_eq!(judged, 0);
        assert_eq!(kept, unwound.restored_from);
    }
}

#[test]
fn a_near_save_is_not_a_far_save() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            0,
            20,
            (0, 0),
            &[
                save_xmm(24, 6, 0x10),
                save_nonvol(20, RDI, 0x18),
                alloc_large(10, 0x2_0000),
                alloc_large(9, 0x100),
                push(1, RBX),
            ],
            &[],
        ),
    );
    let facts = facts_agreeing(&memory, &entry(0x1000, 0x1080, 0x3000));
    assert!(frame_check::far_integer_saves(&memory, BASE, &facts).is_empty());
}

#[test]
fn a_fragment_is_folded_into_its_primary_and_answers_with_its_handler() {
    let mut memory = memory();
    let primary = entry(0x1000, 0x1040, 0x3000);
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            UNW_FLAG_EHANDLER,
            5,
            (0, 0),
            &[alloc_small(5, 0x28), push(1, RBX)],
            &[0x00, 0x18, 0, 0, 0xAA, 0xBB, 0xCC, 0xDD],
        ),
    );
    put(&mut memory, 0x1800, GS_HANDLER_CHECK);
    put(
        &mut memory,
        0x3100,
        &info(
            1,
            UNW_FLAG_CHAININFO,
            1,
            (0, 0),
            &[push(1, RSI)],
            &entry_bytes(&primary),
        ),
    );
    let fragment = entry(0x1100, 0x1140, 0x3100);
    let facts = facts_agreeing(&memory, &fragment);
    assert_eq!(facts.chain.len(), 2);
    assert_eq!(facts.chain[0].entry, fragment);
    assert_eq!(facts.primary(), &primary);
    assert_eq!(
        slots_of(&facts.saved_integers),
        [(RBX, -8, SaveHow::Push), (RSI, -56, SaveHow::Push)]
    );
    assert_eq!(facts.stack_allocation, 56);
    let handler = facts.handler.expect("the primary's handler");
    assert_eq!(handler.flags, UNW_FLAG_EHANDLER);
    assert_eq!(handler.rva, 0x1800);
    assert_eq!(handler.kind, Some(HandlerKind::GsHandlerCheck));

    // The primary itself: the same handler, its own frame.
    let own = facts_agreeing(&memory, &primary);
    assert_eq!(own.stack_allocation, 48);
    assert_eq!(own.handler.map(|h| h.rva), Some(0x1800));
}

#[test]
fn a_handler_the_shape_does_not_know_is_named_by_the_resolver() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER,
            1,
            (0, 0),
            &[push(1, RBX)],
            &[0x00, 0x19, 0, 0],
        ),
    );
    // An import thunk, `jmp [rip + 0]`: no shape.
    put(&mut memory, 0x1900, &[0xFF, 0x25, 0, 0, 0, 0]);
    let function = entry(0x1000, 0x1040, 0x3000);
    let by_shape = frame_facts(&memory, BASE, &function).unwrap();
    let handler = by_shape.handler.expect("a handler");
    assert_eq!(handler.flags, UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER);
    assert_eq!(handler.language_data_rva, 0x3000 + 4 + 4 + 4);
    assert_eq!(handler.kind, None);
    let names = |va: u64| (va == BASE + 0x1900).then(|| "__C_specific_handler".to_string());
    let named = frame_facts_resolving(&memory, BASE, &function, &names).unwrap();
    assert_eq!(
        named.handler.and_then(|h| h.kind),
        Some(HandlerKind::CSpecificHandler)
    );
}

#[test]
fn an_entry_with_no_codes_is_the_return_address_alone() {
    let mut memory = memory();
    put(&mut memory, 0x3000, &info(1, 0, 0, (0, 0), &[], &[]));
    let facts = facts_agreeing(&memory, &entry(0x1000, 0x1010, 0x3000));
    assert!(facts.saved_integers.is_empty() && facts.saved_xmm.is_empty());
    assert_eq!(facts.stack_allocation, 0);
    assert_eq!(facts.establisher_frame, 0);
    assert_eq!(facts.frame, None);
}

#[test]
fn a_frame_register_with_no_allocation() {
    let mut memory = memory();
    // push rbp; mov rbp, rsp
    put(
        &mut memory,
        0x3000,
        &info(1, 0, 4, (RBP, 0), &[set_fpreg(4), push(1, RBP)], &[]),
    );
    let facts = facts_agreeing(&memory, &entry(0x1000, 0x1040, 0x3000));
    let frame = facts.frame.expect("rbp");
    assert_eq!((frame.register, frame.offset, frame.value), (RBP, 0, -8));
    assert_eq!(facts.establisher_frame, -8);
    assert_eq!(facts.stack_allocation, 8);
}

#[test]
fn a_machine_frame_is_stated_and_moves_nothing() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(1, 0, 2, (0, 0), &[push(2, RAX), machframe(0, true)], &[]),
    );
    let facts = frame_facts(&memory, BASE, &entry(0x1000, 0x1040, 0x3000)).unwrap();
    let machine = facts.machine_frame.expect("a machine frame");
    assert!(machine.error_code);
    assert_eq!(facts.stack_allocation, 8);
    // Fix round 1, review I1: a lone machine frame, the first thing the
    // function's prologue runs on, is compared — the unwinder takes `Rip`
    // and `Rsp` out of the frame, which the stack pattern predicts.
    assert_eq!(
        frame_check::against_virtual_unwind(&memory, BASE, &facts, &STACK),
        Verdict::Agrees
    );
}

/// Review I1: a machine frame some code runs before is not a frame the
/// unwinder undoes the way the facts read it forward (it takes `Rsp` out of
/// the frame, and the codes it undoes after that are read from there).
#[test]
fn a_machine_frame_after_other_codes_is_refused() {
    let mut memory = memory();
    // Execution order: push rsi; the machine frame; push rbx.
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            0,
            4,
            (0, 0),
            &[push(4, RBX), machframe(2, false), push(1, RSI)],
            &[],
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x3000));
    assert_eq!(error.code(), "PE0330", "{error}");
}

#[test]
fn two_machine_frames_are_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            0,
            2,
            (0, 0),
            &[machframe(2, false), machframe(0, false)],
            &[],
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x3000));
    assert_eq!(error.code(), "PE0330", "{error}");
}

/// A fragment's codes run after its primary's prologue: a machine frame in
/// the fragment comes after the primary's push.
#[test]
fn a_fragments_machine_frame_after_its_primarys_codes_is_refused() {
    let mut memory = memory();
    let primary = entry(0x1000, 0x1040, 0x3000);
    put(
        &mut memory,
        0x3000,
        &info(1, 0, 1, (0, 0), &[push(1, RBX)], &[]),
    );
    put(
        &mut memory,
        0x3100,
        &info(
            1,
            UNW_FLAG_CHAININFO,
            0,
            (0, 0),
            &[machframe(0, false)],
            &entry_bytes(&primary),
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1100, 0x1140, 0x3100));
    assert_eq!(error.code(), "PE0330", "{error}");
}

/// Review I2: the stack pointer as a frame operand — pushed, moved to the
/// frame, or named the frame register. No compiler emits any of them, and
/// each makes "the slot of register 4" and "the stack pointer the frame
/// computes" two different numbers.
#[test]
fn the_stack_pointer_as_a_frame_operand_is_refused() {
    let shapes: [(&str, Vec<u8>); 3] = [
        ("a push of rsp", info(1, 0, 1, (0, 0), &[push(1, 4)], &[])),
        (
            "a save of rsp",
            info(1, 0, 4, (0, 0), &[save_nonvol(4, 4, 8)], &[]),
        ),
        (
            "rsp as the frame register",
            info(1, 0, 4, (4, 0), &[set_fpreg(4)], &[]),
        ),
    ];
    for (what, bytes) in shapes {
        let mut memory = memory();
        put(&mut memory, 0x3000, &bytes);
        let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x3000));
        assert_eq!(error.code(), "PE0331", "{what}: {error}");
    }
}

/// Review M1: a fragment whose own info names no frame register, chained to
/// a primary that sets rbp, runs with the primary's rbp; the host unwinds
/// it, and the facts answer it.
#[test]
fn a_fragment_without_a_frame_register_under_a_frame_pointer_primary_is_answered() {
    let mut memory = memory();
    let primary = entry(0x1000, 0x1040, 0x3000);
    // push rbp; mov rbp, rsp
    put(
        &mut memory,
        0x3000,
        &info(1, 0, 4, (RBP, 0), &[set_fpreg(4), push(1, RBP)], &[]),
    );
    put(
        &mut memory,
        0x3100,
        &info(
            1,
            UNW_FLAG_CHAININFO,
            1,
            (0, 0),
            &[push(1, RSI)],
            &entry_bytes(&primary),
        ),
    );
    let facts = facts_agreeing(&memory, &entry(0x1100, 0x1140, 0x3100));
    assert_eq!(
        slots_of(&facts.saved_integers),
        [(RBP, -8, SaveHow::Push), (RSI, -16, SaveHow::Push)]
    );
    assert_eq!(facts.frame, None);
}

/// Review M7: a chained parent whose `UnwindInfoAddress` is zero has no
/// info, as an entry with zero has none — not the image's `MZ` read as one.
#[test]
fn a_chain_parent_with_no_unwind_info_is_no_unwind_info() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            UNW_FLAG_CHAININFO,
            0,
            (0, 0),
            &[],
            &entry_bytes(&entry(0x1000, 0x1040, 0)),
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1100, 0x1140, 0x3000));
    assert_eq!(error.code(), "PE0317", "{error}");
}

#[test]
fn version_two_epilogues_absent_and_described() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(2, 0, 1, (0, 0), &[push(1, RBX)], &[]),
    );
    let none = facts_agreeing(&memory, &entry(0x1000, 0x1040, 0x3000));
    assert_eq!(none.epilogs, Epilogs::None);
    // One epilogue of two bytes (`pop rbx; ret`) at the end, and one more
    // 0x20 bytes before the end.
    put(
        &mut memory,
        0x3100,
        &info(
            2,
            0,
            1,
            (0, 0),
            &[vec![slot(2, 6, 1), slot(0x20, 6, 0)], push(1, RBX)],
            &[],
        ),
    );
    let described = facts_agreeing(&memory, &entry(0x1000, 0x1040, 0x3100));
    assert_eq!(
        described.epilogs,
        Epilogs::Described {
            size: 2,
            starts: vec![0x1040 - 2, 0x1040 - 0x20],
        }
    );
}

#[test]
fn an_indirect_entry_is_resolved_once() {
    let mut memory = memory();
    let target = canonical(&mut memory);
    put(&mut memory, 0x2100, &entry_bytes(&target));
    let indirect = entry(0x1000, 0x1080, 0x2100 | 1);
    let facts = facts_agreeing(&memory, &indirect);
    assert_eq!(facts.function, indirect);
    assert_eq!(facts.resolved, target);
}

// ---------------------------------------------------------------------------
// Every refusal, and its code
// ---------------------------------------------------------------------------

fn refusal(memory: &OwnedMemory, base: u64, function: PeRuntimeFunction) -> FrameFactsError {
    frame_facts(memory, base, &function).expect_err("a refusal")
}

fn reader_refusal(error: &FrameFactsError) -> &UnwindInfoError {
    match error {
        FrameFactsError::Info { error, .. } => error,
        other => panic!("not the reader's refusal: {other:?}"),
    }
}

#[test]
fn no_unwind_info_is_neither_unreadable_nor_refused() {
    let memory = memory();
    let error = refusal(&memory, BASE, entry(0x1000, 0x1010, 0));
    assert!(
        matches!(error, FrameFactsError::NoUnwindInfo { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0317");
}

#[test]
fn an_indirect_entry_that_does_not_resolve_is_refused() {
    let mut memory = memory();
    let unmapped = refusal(&memory, BASE, entry(0x1000, 0x1010, 0x2_0000 | 1));
    assert!(
        matches!(unmapped, FrameFactsError::IndirectUnresolved { .. }),
        "{unmapped:?}"
    );
    assert_eq!(unmapped.code(), "PE0318");
    put(
        &mut memory,
        0x2100,
        &entry_bytes(&entry(0x1000, 0x1010, 0x2200 | 1)),
    );
    let twice = refusal(&memory, BASE, entry(0x1000, 0x1010, 0x2100 | 1));
    assert_eq!(twice.code(), "PE0318");
    assert!(twice.to_string().contains("again"), "{twice}");
}

#[test]
fn the_reader_refuses_an_indirect_rva_by_its_code() {
    let memory = memory();
    let error = read_unwind_info_typed(&memory, BASE, 0x3001).unwrap_err();
    assert!(matches!(error, UnwindInfoError::Indirect { .. }));
    assert_eq!(error.code(), "PE0310");
    // The anyhow door's error is the same refusal.
    let anyhow = read_unwind_info(&memory, BASE, 0x3001).unwrap_err();
    assert_eq!(anyhow.downcast_ref::<UnwindInfoError>(), Some(&error));
}

#[test]
fn an_address_past_the_top_is_refused_not_wrapped() {
    let memory = memory();
    let error = refusal(&memory, u64::MAX - 0xff, entry(0x1000, 0x1010, 0x1000));
    assert!(
        matches!(
            reader_refusal(&error),
            UnwindInfoError::AddressOverflow {
                part: UnwindInfoPart::Header,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0311");
}

#[test]
fn an_unwind_info_truncated_at_the_end_of_mapped_memory_is_unreadable() {
    let mut memory = memory();
    // The header in the image's last four bytes, four codes past its end.
    let at = IMAGE_SIZE as u32 - 4;
    put(&mut memory, at, &[1, 8, 4, 0]);
    let error = refusal(&memory, BASE, entry(0x1000, 0x1010, at));
    assert!(
        matches!(
            reader_refusal(&error),
            UnwindInfoError::Unreadable {
                part: UnwindInfoPart::Codes { count: 4 },
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0312");
}

#[test]
fn a_version_the_unwinder_does_not_know_is_refused() {
    let mut memory = memory();
    put(&mut memory, 0x3000, &info(3, 0, 0, (0, 0), &[], &[]));
    let error = refusal(&memory, BASE, entry(0x1000, 0x1010, 0x3000));
    assert!(matches!(
        reader_refusal(&error),
        UnwindInfoError::Version { version: 3, .. }
    ));
    assert_eq!(error.code(), "PE0313");
}

#[test]
fn codes_past_the_count_are_refused() {
    let mut memory = memory();
    // SAVE_NONVOL needs two slots; CountOfCodes is one.
    put(&mut memory, 0x3000, &[1, 8, 1, 0, 8, 0x44, 0, 0]);
    let error = refusal(&memory, BASE, entry(0x1000, 0x1010, 0x3000));
    assert!(
        matches!(
            reader_refusal(&error),
            UnwindInfoError::CodesPastCount {
                needs: 2,
                count: 1,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0314");
}

#[test]
fn a_spare_code_is_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(1, 0, 4, (0, 0), &[vec![slot(4, 7, 0), 0]], &[]),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1010, 0x3000));
    assert!(matches!(
        reader_refusal(&error),
        UnwindInfoError::SpareCode { slot: 0, .. }
    ));
    assert_eq!(error.code(), "PE0315");
}

#[test]
fn an_op_past_the_table_is_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(1, 0, 4, (0, 0), &[vec![slot(4, 11, 0)]], &[]),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1010, 0x3000));
    assert!(matches!(
        reader_refusal(&error),
        UnwindInfoError::UnknownOp { op: 11, .. }
    ));
    assert_eq!(error.code(), "PE0316");
}

#[test]
fn a_chain_to_an_indirect_parent_is_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            UNW_FLAG_CHAININFO,
            0,
            (0, 0),
            &[],
            &entry_bytes(&entry(0x1000, 0x1040, 0x3101)),
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1100, 0x1140, 0x3000));
    assert!(
        matches!(error, FrameFactsError::ChainedIndirect { depth: 0, .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0319");
}

#[test]
fn a_chain_cycle_is_refused() {
    let mut memory = memory();
    // 0x3000 chains to 0x3100, which chains back to 0x3000.
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            UNW_FLAG_CHAININFO,
            0,
            (0, 0),
            &[],
            &entry_bytes(&entry(0x1000, 0x1040, 0x3100)),
        ),
    );
    put(
        &mut memory,
        0x3100,
        &info(
            1,
            UNW_FLAG_CHAININFO,
            0,
            (0, 0),
            &[],
            &entry_bytes(&entry(0x1100, 0x1140, 0x3000)),
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1100, 0x1140, 0x3000));
    assert!(
        matches!(error, FrameFactsError::ChainCycle { depth: 2, .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0320");
}

#[test]
fn a_chain_past_the_depth_cap_is_refused() {
    let mut memory = memory();
    // MAX_CHAIN_DEPTH + 2 distinct infos, each chaining to the next but the
    // last, which ends the chain: one link past the deepest the unwinder
    // follows, and no further (build slot, probe 5: a chain that ran on
    // past the cap was refused by a cap one deeper too).
    let links = MAX_CHAIN_DEPTH + 2;
    for index in 0..links as u32 - 1 {
        let next = entry(0x1000, 0x1040, 0x4000 + 0x20 * (index + 1));
        put(
            &mut memory,
            0x4000 + 0x20 * index,
            &info(1, UNW_FLAG_CHAININFO, 0, (0, 0), &[], &entry_bytes(&next)),
        );
    }
    put(
        &mut memory,
        0x4000 + 0x20 * (links as u32 - 1),
        &info(1, 0, 1, (0, 0), &[push(1, RBX)], &[]),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x4000));
    assert!(
        matches!(error, FrameFactsError::ChainTooDeep { max, .. } if max == MAX_CHAIN_DEPTH),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0321");
    // One link shorter is the deepest chain the unwinder follows, and the
    // facts fold all of it.
    let mut memory = crate::memory();
    for index in 0..MAX_CHAIN_DEPTH as u32 {
        let next = entry(0x1000, 0x1040, 0x4000 + 0x20 * (index + 1));
        put(
            &mut memory,
            0x4000 + 0x20 * index,
            &info(1, UNW_FLAG_CHAININFO, 0, (0, 0), &[], &entry_bytes(&next)),
        );
    }
    put(
        &mut memory,
        0x4000 + 0x20 * MAX_CHAIN_DEPTH as u32,
        &info(1, 0, 1, (0, 0), &[push(1, RBX)], &[]),
    );
    let deepest = facts_agreeing(&memory, &entry(0x1000, 0x1040, 0x4000));
    assert_eq!(deepest.chain.len(), MAX_CHAIN_DEPTH + 1);
}

#[test]
fn an_epilog_op_in_version_one_is_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            0,
            1,
            (0, 0),
            &[vec![slot(2, 6, 1), 0], push(1, RBX)],
            &[],
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x3000));
    assert!(
        matches!(error, FrameFactsError::EpilogInVersion1 { depth: 0, .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0322");
}

#[test]
fn set_fpreg_without_a_frame_register_is_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(1, 0, 4, (0, 0), &[set_fpreg(4), push(1, RBP)], &[]),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x3000));
    assert!(
        matches!(error, FrameFactsError::SetFpregWithoutFrameRegister { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0323");
}

#[test]
fn a_frame_register_no_code_sets_is_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(1, 0, 1, (RBP, 0), &[push(1, RBP)], &[]),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x3000));
    assert!(
        matches!(
            error,
            FrameFactsError::FrameRegisterNeverSet { register: RBP, .. }
        ),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0324");
}

/// The fuzz target's first finding (task FACADE4): two `UWOP_SET_FPREG`s
/// around a push of the frame register. Forward, the frame register ends at
/// the second's value; undone from the body, the push restores it before
/// the first `SET_FPREG` is undone, so the unwinder's frame is another one.
#[test]
fn codes_that_state_two_frames_are_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            0,
            8,
            (RBP, 0),
            &[
                set_fpreg(8),
                alloc_small(7, 0x10),
                push(2, RBP),
                set_fpreg(1),
            ],
            &[],
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x3000));
    assert!(
        matches!(error, FrameFactsError::Inconsistent { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0329");
}

/// A machine frame, placed where it may be (the first code run), does not
/// end the backward replay early: the replay's last checks still see codes
/// that leave the stack pointer off the entry's (build slot, probe 7).
/// Forward: `mov rbp, rsp; sub rsp, 16; mov rbp, rsp`, the body's rbp at
/// −16; undone from the body, the first `SET_FPREG` puts the stack pointer
/// at −16 again.
#[test]
fn a_machine_frame_does_not_end_the_replay_before_its_last_checks() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            1,
            0,
            8,
            (RBP, 0),
            &[
                set_fpreg(8),
                alloc_small(4, 0x10),
                set_fpreg(2),
                machframe(0, false),
            ],
            &[],
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1040, 0x3000));
    assert!(
        matches!(error, FrameFactsError::Inconsistent { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0329");
}

#[test]
fn a_version_two_epilogue_larger_than_its_function_is_refused() {
    let mut memory = memory();
    put(
        &mut memory,
        0x3000,
        &info(
            2,
            0,
            1,
            (0, 0),
            &[vec![slot(0x40, 6, 1), 0], push(1, RBX)],
            &[],
        ),
    );
    let error = refusal(&memory, BASE, entry(0x1000, 0x1010, 0x3000));
    assert!(
        matches!(error, FrameFactsError::EpilogOutsideFunction { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0325");
}

// ---------------------------------------------------------------------------
// The section table of a mapped module (R20)
// ---------------------------------------------------------------------------

/// `(name, VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData,
/// Characteristics)`.
type Header = (&'static str, u32, u32, u32, u32, u32);

const TEXT: Header = (".text", 0x1234, 0x1000, 0x1400, 0x400, 0x6000_0020);
const RDATA: Header = (".rdata", 0x800, 0x3000, 0x800, 0x1800, 0x4000_0040);
const DATA: Header = (".data", 0x2100, 0x4000, 0x200, 0x2000, 0xC000_0040);

/// A PE32+ header page: `e_lfanew` 0x40, a 0xF0-byte optional header, the
/// table at 0x148.
fn pe_headers(sections: &[Header], size_of_headers: u32, count: u16) -> Vec<u8> {
    let mut page = vec![0u8; 0x1000];
    let put16 = |page: &mut Vec<u8>, at: usize, value: u16| {
        page[at..at + 2].copy_from_slice(&value.to_le_bytes())
    };
    let put32 = |page: &mut Vec<u8>, at: usize, value: u32| {
        page[at..at + 4].copy_from_slice(&value.to_le_bytes())
    };
    page[0..2].copy_from_slice(b"MZ");
    put32(&mut page, 0x3c, 0x40);
    page[0x40..0x44].copy_from_slice(b"PE\0\0");
    put16(&mut page, 0x44, 0x8664);
    put16(&mut page, 0x46, count);
    put16(&mut page, 0x54, 0xF0);
    put16(&mut page, 0x56, 0x2022);
    put16(&mut page, 0x58, 0x20b);
    put32(&mut page, 0x58 + 0x20, 0x1000);
    put32(&mut page, 0x58 + 0x24, 0x200);
    put32(&mut page, 0x58 + 0x38, 0x7000);
    put32(&mut page, 0x58 + 0x3c, size_of_headers);
    put32(&mut page, 0x58 + 0x6c, 16);
    for (index, (name, virtual_size, rva, raw_size, raw_ptr, characteristics)) in
        sections.iter().enumerate()
    {
        let at = 0x148 + 40 * index;
        if at + 40 > page.len() {
            break;
        }
        page[at..at + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut page, at + 8, *virtual_size);
        put32(&mut page, at + 12, *rva);
        put32(&mut page, at + 16, *raw_size);
        put32(&mut page, at + 20, *raw_ptr);
        put32(&mut page, at + 36, *characteristics);
    }
    page
}

fn header_memory(page: &[u8]) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(BASE, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    memory.write(BASE, page).unwrap();
    memory
}

#[test]
fn the_section_table_is_read_out_of_the_header_page_alone() {
    let memory = header_memory(&pe_headers(&[TEXT, RDATA, DATA], 0x400, 3));
    let sections = mapped_sections(&memory, BASE).expect("the table");
    let got: Vec<(String, u32, u32, u32, u32, u32, u32)> = sections
        .iter()
        .map(|s| {
            (
                s.name.clone(),
                s.rva,
                s.mapped_size,
                s.virtual_size,
                s.raw_size,
                s.characteristics,
                s.permission.bits(),
            )
        })
        .collect();
    let rx = (Permission::READ | Permission::EXEC).bits();
    let rw = (Permission::READ | Permission::WRITE).bits();
    assert_eq!(
        got,
        [
            (
                ".text".to_string(),
                0x1000,
                0x2000,
                0x1234,
                0x1400,
                0x6000_0020,
                rx
            ),
            (
                ".rdata".to_string(),
                0x3000,
                0x1000,
                0x800,
                0x800,
                0x4000_0040,
                Permission::READ.bits()
            ),
            (
                ".data".to_string(),
                0x4000,
                0x3000,
                0x2100,
                0x200,
                0xC000_0040,
                rw
            ),
        ]
    );
}

#[test]
fn headers_that_are_not_a_pe_are_refused_by_code() {
    let mut page = pe_headers(&[TEXT], 0x400, 1);
    page[0] = b'X';
    let error = mapped_sections(&header_memory(&page), BASE).unwrap_err();
    assert!(
        matches!(error, MappedSectionsError::Headers { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0326");
}

#[test]
fn section_headers_running_off_the_mapped_headers_are_refused() {
    // SizeOfHeaders 0x200 and twelve headers from 0x148: the table ends at
    // 0x328.
    let error = mapped_sections(&header_memory(&pe_headers(&[TEXT], 0x200, 12)), BASE).unwrap_err();
    assert!(
        matches!(
            error,
            MappedSectionsError::TableOutsideHeaders {
                count: 12,
                size_of_headers: 0x200,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0327");

    // SizeOfHeaders 0x2000 and 120 headers: the table runs off the one
    // header page the memory holds.
    let error =
        mapped_sections(&header_memory(&pe_headers(&[TEXT], 0x2000, 120)), BASE).unwrap_err();
    assert!(
        matches!(error, MappedSectionsError::Unreadable { index: 94, .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0328");
}

#[test]
fn a_table_the_loader_would_refuse_is_refused_with_the_loaders_code() {
    let overlapping = (".data", 0x2100, 0x2000, 0x200, 0x2000, 0xC000_0040);
    let error = mapped_sections(
        &header_memory(&pe_headers(&[TEXT, overlapping], 0x400, 2)),
        BASE,
    )
    .unwrap_err();
    assert!(
        matches!(error, MappedSectionsError::Geometry { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0004");
}
