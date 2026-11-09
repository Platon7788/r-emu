//! Hardening wave 5, task 1: `rdex::unwind::virtual_unwind` and
//! `rdex::pe_exception::read_unwind_info` on hand-built `UNWIND_INFO` blobs,
//! one case per op kind, plus the reader's refusals.
//!
//! These run on any host: the image is a synthetic one in an `OwnedMemory`
//! and the stack a counting pattern (every 8-byte slot holds its own
//! address), so an expectation reads as "this register came from that
//! slot". What the *host* does with the same blobs is the business of
//! `virtual_unwind_host_oracle.rs`, which is Windows-only; the expectations
//! here are the ones that oracle measured on 2026-09-18, restated so that a
//! Linux runner still checks the replay arithmetic against them. A red here
//! and a green there is impossible by construction on a Windows host, and a
//! red here alone on another host is the arithmetic having moved.
//!
//! Every case was made red once by breaking the one thing it checks
//! (rule 3); the report for this task quotes each.

mod unwind_fixture;

use rdex::process_trait::ProcessArchitecture;
use rdex::{
    Epilogue, HandlerType, MAX_CHAIN_DEPTH, PeRuntimeFunction, StackAdjust, Terminator,
    ThreadContext, UnwindCode, Unwound, epilogue_at, read_unwind_info, virtual_unwind,
};
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

use unwind_fixture::{self as fx, Trailer, canonical};

/// Where the synthetic image sits.
const IMAGE: u64 = 0x1_0000_0000;
/// The code's RVA inside it.
const CODE: u32 = 0x1000;
/// Where `UNWIND_INFO`s start.
const INFO: u32 = 0x2000;
/// The pattern stack.
const STACK: u64 = 0x7000_0000;
const STACK_SIZE: usize = 0x40_0000;
/// The incoming `Rsp`.
const RSP: u64 = STACK + 0x10_0000;
/// The nonvolatile registers are spaced this far apart above `RSP`, as in
/// the oracle.
const SPACING: u64 = 0x1_0000;

/// A synthetic image plus a pattern stack.
struct Fixture {
    memory: OwnedMemory,
    next_info: u32,
}

impl Fixture {
    fn new() -> Self {
        let mut memory = OwnedMemory::new();
        memory.map(IMAGE, 0x4000, Permission::ALL).unwrap();
        memory
            .map(STACK, STACK_SIZE, Permission::READ | Permission::WRITE)
            .unwrap();
        let mut pattern = vec![0u8; STACK_SIZE];
        for (index, chunk) in pattern.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *chunk = (STACK + index as u64 * 8).to_le_bytes();
        }
        memory.write(STACK, &pattern).unwrap();
        Fixture {
            memory,
            next_info: INFO,
        }
    }

    fn code(&mut self, bytes: &[u8]) {
        self.memory.write(IMAGE + u64::from(CODE), bytes).unwrap();
    }

    fn info(&mut self, bytes: &[u8]) -> u32 {
        let rva = self.next_info;
        self.memory.write(IMAGE + u64::from(rva), bytes).unwrap();
        self.next_info += (bytes.len() as u32).next_multiple_of(4);
        rva
    }

    fn entry(&self, length: u32, unwind_info: u32) -> PeRuntimeFunction {
        PeRuntimeFunction {
            begin: CODE,
            end: CODE + length,
            unwind_info,
        }
    }

    /// The incoming context: `Rsp`, the nonvolatiles spaced above it, the
    /// rest recognisable — the oracle's `starting_context`.
    fn context(offset: u32) -> ThreadContext {
        let mut context = ThreadContext::new_x64(7, 0);
        context.rip = IMAGE + u64::from(CODE) + u64::from(offset);
        context.gpr = [
            0xA0A0_A0A0_A0A0_A0A0,
            0xC1C1_C1C1_C1C1_C1C1,
            0xD2D2_D2D2_D2D2_D2D2,
            RSP + SPACING,
            RSP,
            RSP + 2 * SPACING,
            RSP + 3 * SPACING,
            RSP + 4 * SPACING,
            0x0808_0808_0808_0808,
            0x0909_0909_0909_0909,
            0x0A0A_0A0A_0A0A_0A0A,
            0x0B0B_0B0B_0B0B_0B0B,
            RSP + 5 * SPACING,
            RSP + 6 * SPACING,
            RSP + 7 * SPACING,
            RSP + 8 * SPACING,
        ];
        context.xmm =
            std::array::from_fn(|index| (0xF0u128 + index as u128) << 120 | index as u128);
        context
    }

    fn unwind(&self, entry: &PeRuntimeFunction, offset: u32, handler_type: HandlerType) -> Unwound {
        let context = Self::context(offset);
        virtual_unwind(
            &self.memory,
            IMAGE,
            context.rip,
            entry,
            &context,
            handler_type,
        )
        .unwrap_or_else(|error| panic!("unwinding {entry:?} at offset {offset}: {error:#}"))
    }

    fn unwind_err(&self, entry: &PeRuntimeFunction, offset: u32) -> String {
        let context = Self::context(offset);
        virtual_unwind(
            &self.memory,
            IMAGE,
            context.rip,
            entry,
            &context,
            HandlerType::None,
        )
        .expect_err("expected a refusal")
        .to_string()
    }
}

/// What the pattern stack holds at `address`.
fn slot_at(address: u64) -> u64 {
    address
}

/// The 16 bytes of pattern at `address`, as an XMM value.
fn xmm_at(address: u64) -> u128 {
    u128::from(slot_at(address)) | (u128::from(slot_at(address + 8)) << 64)
}

const RBX: usize = 3;
const RSP_INDEX: usize = 4;
const RBP: usize = 5;
const RSI: usize = 6;
const R12: usize = 12;

// ===========================================================================
// The prologue codes, one case each
// ===========================================================================

#[test]
fn push_nonvol_pops_in_reverse_order_and_the_return_address_last() {
    let mut fixture = Fixture::new();
    fixture.code(&canonical::CODE);
    let info = fixture.info(&canonical::info(0, Trailer::None));
    let entry = fixture.entry(canonical::CODE.len() as u32, info);

    // After `push rbp; push rbx` (offset 2): rbx off the top, rbp under it,
    // the return address under that.
    let unwound = fixture.unwind(&entry, 2, HandlerType::None);
    assert_eq!(unwound.context.gpr[RBX], slot_at(RSP));
    assert_eq!(unwound.context.gpr[RBP], slot_at(RSP + 8));
    assert_eq!(unwound.context.rip, slot_at(RSP + 16));
    assert_eq!(unwound.context.gpr[RSP_INDEX], RSP + 24);
    assert_eq!(unwound.establisher_frame, RSP, "not yet established");
}

#[test]
fn nothing_replays_at_begin_and_only_the_passed_codes_at_begin_plus_one() {
    let mut fixture = Fixture::new();
    fixture.code(&canonical::CODE);
    let info = fixture.info(&canonical::info(0, Trailer::None));
    let entry = fixture.entry(canonical::CODE.len() as u32, info);

    let at_begin = fixture.unwind(&entry, 0, HandlerType::None);
    assert_eq!(
        at_begin.context.rip,
        slot_at(RSP),
        "[rsp] is the return address"
    );
    assert_eq!(at_begin.context.gpr[RSP_INDEX], RSP + 8);
    assert_eq!(
        at_begin.context.gpr[RBP],
        RSP + 2 * SPACING,
        "rbp untouched"
    );

    let after_one = fixture.unwind(&entry, 1, HandlerType::None);
    assert_eq!(
        after_one.context.gpr[RBP],
        slot_at(RSP),
        "only `push rbp` has run"
    );
    assert_eq!(after_one.context.gpr[RBX], RSP + SPACING, "rbx untouched");
    assert_eq!(after_one.context.rip, slot_at(RSP + 8));
}

#[test]
fn alloc_small_and_both_alloc_large_forms_release_the_frame() {
    let mut fixture = Fixture::new();
    fixture.code(&[0x90; 32]);
    // ALLOC_SMALL 0x30 at 4, ALLOC_LARGE two-slot 0x1000 at 11, ALLOC_LARGE
    // three-slot 0x12_3450 at 18 — 0x12_3450 is 0x2468a units of 8, past the
    // two-slot form's 0xffff.
    let info = fixture.info(&fx::unwind_info(
        1,
        0,
        18,
        None,
        &[
            fx::code(18, fx::UWOP_ALLOC_LARGE, 1),
            fx::slot(0x3450),
            fx::slot(0x0012),
            fx::code(11, fx::UWOP_ALLOC_LARGE, 0),
            fx::slot(0x1000 / 8),
            fx::code(4, fx::UWOP_ALLOC_SMALL, 5),
        ],
        Trailer::None,
    ));
    let entry = fixture.entry(32, info);
    let unwound = fixture.unwind(&entry, 18, HandlerType::None);
    let released = 0x30 + 0x1000 + 0x12_3450;
    assert_eq!(unwound.context.rip, slot_at(RSP + released));
    assert_eq!(unwound.context.gpr[RSP_INDEX], RSP + released + 8);

    // Before the large ones ran, only the small one is released.
    let unwound = fixture.unwind(&entry, 10, HandlerType::None);
    assert_eq!(unwound.context.rip, slot_at(RSP + 0x30));
}

#[test]
fn set_fpreg_rebases_rsp_on_the_frame_register_and_establishes_the_frame() {
    let mut fixture = Fixture::new();
    fixture.code(&canonical::CODE);
    let info = fixture.info(&canonical::info(0, Trailer::None));
    let entry = fixture.entry(canonical::CODE.len() as u32, info);
    let rbp = Fixture::context(0).gpr[RBP];
    let frame = rbp - 0x20;

    // Past the prologue: rsp comes from rbp - 16 * FrameOffset, then the
    // allocation is released and the pushes popped from there.
    let unwound = fixture.unwind(&entry, canonical::SIZE_OF_PROLOG as u32, HandlerType::None);
    assert_eq!(unwound.establisher_frame, frame);
    assert_eq!(unwound.context.gpr[RBX], slot_at(frame + 0x30));
    assert_eq!(unwound.context.gpr[RBP], slot_at(frame + 0x38));
    assert_eq!(unwound.context.rip, slot_at(frame + 0x40));
    assert_eq!(unwound.context.gpr[RSP_INDEX], frame + 0x48);

    // Between `sub rsp` and `lea rbp` (offset 6): not yet established, so
    // the frame is rsp and the allocation is released from rsp.
    let unwound = fixture.unwind(&entry, 6, HandlerType::None);
    assert_eq!(unwound.establisher_frame, RSP);
    assert_eq!(unwound.context.rip, slot_at(RSP + 0x40));
}

#[test]
fn save_nonvol_near_scales_by_eight_and_far_does_not() {
    let mut fixture = Fixture::new();
    fixture.code(&[0x90; 16]);
    let info = fixture.info(&fx::unwind_info(
        1,
        0,
        8,
        None,
        &[
            fx::code(8, fx::UWOP_SAVE_NONVOL_FAR, fx::R12),
            fx::slot(0x2340),
            fx::slot(0x0001),
            fx::code(4, fx::UWOP_SAVE_NONVOL, fx::RSI),
            fx::slot(5),
        ],
        Trailer::None,
    ));
    let entry = fixture.entry(16, info);
    let unwound = fixture.unwind(&entry, 8, HandlerType::None);
    assert_eq!(
        unwound.context.gpr[RSI],
        slot_at(RSP + 5 * 8),
        "near: slot 5 is 0x28 bytes up"
    );
    assert_eq!(
        unwound.context.gpr[R12],
        slot_at(RSP + 0x1_2340),
        "far: bytes, unscaled"
    );
    assert_eq!(unwound.context.rip, slot_at(RSP), "a save moves nothing");
}

#[test]
fn save_xmm128_near_scales_by_sixteen_and_far_does_not() {
    let mut fixture = Fixture::new();
    fixture.code(&[0x90; 16]);
    let info = fixture.info(&fx::unwind_info(
        1,
        0,
        8,
        None,
        &[
            fx::code(8, fx::UWOP_SAVE_XMM128_FAR, 9),
            fx::slot(0x3450),
            fx::slot(0x0002),
            fx::code(4, fx::UWOP_SAVE_XMM128, 6),
            fx::slot(3),
        ],
        Trailer::None,
    ));
    let entry = fixture.entry(16, info);
    let unwound = fixture.unwind(&entry, 8, HandlerType::None);
    assert_eq!(
        unwound.context.xmm[6],
        xmm_at(RSP + 3 * 16),
        "near: slot 3 is 0x30 bytes up"
    );
    assert_eq!(
        unwound.context.xmm[9],
        xmm_at(RSP + 0x2_3450),
        "far: bytes, unscaled"
    );
    assert_eq!(
        unwound.context.xmm[7],
        Fixture::context(0).xmm[7],
        "the others untouched"
    );
}

#[test]
fn push_machframe_yields_rip_and_rsp_with_and_without_an_error_code() {
    for error_code in [false, true] {
        let mut fixture = Fixture::new();
        fixture.code(&[0x90; 8]);
        let info = fixture.info(&fx::unwind_info(
            1,
            0,
            0,
            None,
            &[fx::code(0, fx::UWOP_PUSH_MACHFRAME, u8::from(error_code))],
            Trailer::None,
        ));
        let entry = fixture.entry(8, info);
        let unwound = fixture.unwind(&entry, 2, HandlerType::None);
        let skip = if error_code { 8 } else { 0 };
        // The frame: [error code,] RIP, CS, EFLAGS, RSP, SS.
        assert_eq!(
            unwound.context.rip,
            slot_at(RSP + skip),
            "error code {error_code}: RIP"
        );
        assert_eq!(
            unwound.context.gpr[RSP_INDEX],
            slot_at(RSP + skip + 24),
            "error code {error_code}: RSP, not the slot above the frame"
        );
        assert_eq!(unwound.establisher_frame, RSP);
    }
}

#[test]
fn a_chained_fragment_replays_the_primarys_prologue_over_its_own_frame_and_answers_its_handler() {
    let mut fixture = Fixture::new();
    fixture.code(&canonical::CODE);
    const LANGUAGE_DATA: &[u8] = &[0xaa, 0xbb, 0xcc, 0xdd];
    let primary_info = fixture.info(&canonical::info(
        fx::UNW_FLAG_EHANDLER,
        Trailer::Handler(0x1f00, LANGUAGE_DATA),
    ));
    let end = CODE + canonical::CODE.len() as u32;
    let fragment_info = fixture.info(&fx::unwind_info(
        1,
        fx::UNW_FLAG_CHAININFO,
        0,
        None,
        &[],
        Trailer::Chain(CODE, end, primary_info),
    ));
    // The fragment sits 0x100 past the code, two nops.
    fixture
        .memory
        .write(IMAGE + u64::from(CODE) + 0x100, &[0x90, 0x90])
        .unwrap();
    let fragment = PeRuntimeFunction {
        begin: CODE + 0x100,
        end: CODE + 0x102,
        unwind_info: fragment_info,
    };
    let rbp = Fixture::context(0).gpr[RBP];
    let rebased = rbp - 0x20;

    let unwound = fixture.unwind(&fragment, 0x101, HandlerType::Exception);
    // Measured on the host: the frame base for the primary's SAVE_NONVOL is
    // the fragment's establisher frame (rsp: no frame register of its own),
    // SET_FPREG then rebases rsp on the primary's frame register.
    assert_eq!(unwound.establisher_frame, RSP);
    assert_eq!(unwound.context.gpr[RSI], slot_at(RSP + 0x28));
    assert_eq!(unwound.context.gpr[RBX], slot_at(rebased + 0x30));
    assert_eq!(unwound.context.rip, slot_at(rebased + 0x40));
    // The handler is the primary's, for the requested type only.
    assert_eq!(unwound.handler, Some(IMAGE + 0x1f00));
    assert_eq!(
        unwound.language_data,
        Some(IMAGE + u64::from(primary_info) + 4 + 6 * 2 + 4)
    );
    let unwound = fixture.unwind(&fragment, 0x101, HandlerType::Unwind);
    assert_eq!(unwound.handler, None, "UHANDLER not set on the primary");
}

#[test]
fn a_chain_that_loops_is_refused_at_the_depth_limit_by_name() {
    let mut fixture = Fixture::new();
    fixture.code(&[0x90; 8]);
    // An info that chains to an entry whose info is itself.
    let rva = fixture.next_info;
    let info = fixture.info(&fx::unwind_info(
        1,
        fx::UNW_FLAG_CHAININFO,
        0,
        None,
        &[],
        Trailer::Chain(CODE, CODE + 8, rva),
    ));
    assert_eq!(info, rva);
    let entry = fixture.entry(8, info);
    let error = fixture.unwind_err(&entry, 1);
    assert!(
        error.contains(&format!("more than {MAX_CHAIN_DEPTH} deep")) && error.contains("loop"),
        "{error}"
    );
}

#[test]
fn the_handler_is_the_requested_types_only_past_the_prologue_and_never_in_an_epilogue() {
    let mut fixture = Fixture::new();
    fixture.code(&canonical::CODE);
    let info = fixture.info(&canonical::info(
        fx::UNW_FLAG_EHANDLER | fx::UNW_FLAG_UHANDLER,
        Trailer::Handler(0x1f00, &[1, 2, 3, 4]),
    ));
    let entry = fixture.entry(canonical::CODE.len() as u32, info);
    let handler = Some(IMAGE + 0x1f00);
    let language_data = Some(IMAGE + u64::from(info) + 4 + 6 * 2 + 4);

    let body = canonical::SIZE_OF_PROLOG as u32 + 1;
    assert_eq!(
        fixture.unwind(&entry, body, HandlerType::None).handler,
        None
    );
    let unwound = fixture.unwind(&entry, body, HandlerType::Exception);
    assert_eq!(
        (unwound.handler, unwound.language_data),
        (handler, language_data)
    );
    let unwound = fixture.unwind(&entry, body, HandlerType::Unwind);
    assert_eq!(
        (unwound.handler, unwound.language_data),
        (handler, language_data)
    );
    // Inside the prologue: none (measured on the host).
    assert_eq!(
        fixture.unwind(&entry, 14, HandlerType::Exception).handler,
        None
    );
    // In the epilogue: none.
    assert_eq!(
        fixture
            .unwind(&entry, canonical::EPILOGUE_OFFSET, HandlerType::Exception)
            .handler,
        None
    );
}

// ===========================================================================
// Epilogues
// ===========================================================================

#[test]
fn a_version_one_epilogue_is_recognised_by_its_bytes_and_emulated_forward() {
    let mut fixture = Fixture::new();
    fixture.code(&canonical::CODE);
    let info = fixture.info(&canonical::info(0, Trailer::None));
    let entry = fixture.entry(canonical::CODE.len() as u32, info);
    let rbp = Fixture::context(0).gpr[RBP];

    // `lea rsp, [rbp + 0x10]; pop rbx; pop rbp; ret` at 17.
    let context = Fixture::context(canonical::EPILOGUE_OFFSET);
    let decoded = read_unwind_info(&fixture.memory, IMAGE, info).unwrap();
    assert_eq!(
        epilogue_at(&fixture.memory, IMAGE, context.rip, &entry, &decoded).unwrap(),
        Some(Epilogue::Bytes {
            adjust: StackAdjust::Lea {
                register: fx::RBP,
                disp: 0x10,
                wide: false,
            },
            pops: vec![fx::RBX, fx::RBP],
            terminator: Terminator::Ret,
        })
    );
    let unwound = fixture.unwind(&entry, canonical::EPILOGUE_OFFSET, HandlerType::None);
    let rebased = rbp + 0x10;
    assert_eq!(unwound.context.gpr[RBX], slot_at(rebased));
    assert_eq!(unwound.context.gpr[RBP], slot_at(rebased + 8));
    assert_eq!(unwound.context.rip, slot_at(rebased + 16));
    assert_eq!(unwound.context.gpr[RSP_INDEX], rebased + 24);
    assert_eq!(
        unwound.context.gpr[RSI],
        RSP + 3 * SPACING,
        "the prologue codes are not consulted"
    );
    // A frame register: the establisher frame is the return address's slot.
    assert_eq!(unwound.establisher_frame, rebased + 16);

    // `pop rbx; pop rbp; ret` at 21, from the incoming rsp.
    let unwound = fixture.unwind(&entry, 21, HandlerType::None);
    assert_eq!(unwound.context.gpr[RBX], slot_at(RSP));
    assert_eq!(unwound.context.rip, slot_at(RSP + 16));
    assert_eq!(unwound.establisher_frame, RSP + 16);

    // Inside the `lea` (offset 18) the bytes are not an epilogue.
    let context = Fixture::context(18);
    assert_eq!(
        epilogue_at(&fixture.memory, IMAGE, context.rip, &entry, &decoded).unwrap(),
        None
    );
}

#[test]
fn one_bnd_prefix_stands_before_every_terminator_and_counts_in_a_jumps_length() {
    let mut fixture = Fixture::new();
    fixture.code(&[0x53; 0x40]);
    let info = fixture.info(&fx::unwind_info(
        1,
        0,
        1,
        None,
        &[fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX)],
        Trailer::None,
    ));
    let entry = fixture.entry(0x40, info);
    let decoded = read_unwind_info(&fixture.memory, IMAGE, info).unwrap();
    let offset = 0x10u32;
    let pc = Fixture::context(offset).rip;
    let mut decide = |bytes: &[u8]| {
        fixture.memory.write(pc, bytes).unwrap();
        match epilogue_at(&fixture.memory, IMAGE, pc, &entry, &decoded).unwrap() {
            Some(Epilogue::Bytes { terminator, .. }) => Some(terminator),
            Some(other) => panic!("{other:?}"),
            None => None,
        }
    };
    let bnd_ret = |imm16| Terminator::PrefixedRet {
        prefix: 0xf2,
        imm16,
    };
    let rep_ret = Terminator::PrefixedRet {
        prefix: 0xf3,
        imm16: false,
    };
    assert_eq!(decide(&[0xf2, 0xc3]), Some(bnd_ret(false)));
    assert_eq!(decide(&[0xf2, 0xc2, 8, 0]), Some(bnd_ret(true)));
    assert_eq!(decide(&[0xf2, 0xf3, 0xc3]), Some(rep_ret));
    let begin = -(i64::from(offset) + 3);
    assert_eq!(
        decide(&[0xf2, 0xeb, begin as i8 as u8]),
        Some(Terminator::JmpRel8)
    );
    assert_eq!(
        decide(&[&[0xf2, 0xe9], &((begin - 3) as i32).to_le_bytes()[..]].concat()),
        Some(Terminator::JmpRel32)
    );
    assert_eq!(
        decide(&[0xf2, 0xff, 0x25, 0, 0, 0, 0]),
        Some(Terminator::JmpRipRelative)
    );
    assert_eq!(
        decide(&[0xf2, 0x48, 0xff, 0xe0]),
        Some(Terminator::JmpIndirectRex)
    );
    // A pop, then the prefix.
    assert_eq!(
        decide(&[0x5b, 0xf2, 0xeb, (begin - 1) as i8 as u8]),
        Some(Terminator::JmpRel8)
    );
    // The prefix is once only, and is the host's for `f2` alone.
    assert_eq!(decide(&[0xf2, 0xf2, 0xc3]), None);
    assert_eq!(decide(&[0xf3, 0xeb, 0x7f]), None);
    assert_eq!(decide(&[0xf3, 0xc2, 8, 0]), None);
    // The prefix is a byte of the jump: one byte further stays in the function.
    assert_eq!(decide(&[0xf2, 0xeb, (begin + 1) as i8 as u8]), None);
}

/// The pop scan's bound (`MAX_EPILOGUE_POPS`): the host's matcher has none,
/// and a run of `58` a hostile image or dump chooses costs a read per byte for
/// every frame that lands in it. A `pop` counts as one in either encoding, and
/// a run reaching the end of what is mapped stops at the ceiling rather than
/// at the edge, which is what says the scan did not walk it.
#[test]
fn a_run_of_pops_is_read_to_the_ceiling_and_refused_by_name_past_it() {
    let mut fixture = Fixture::new();
    let info = fixture.info(&fx::unwind_info(
        1,
        0,
        1,
        None,
        &[fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX)],
        Trailer::None,
    ));
    let entry = fixture.entry(0x2000, info);
    let decoded = read_unwind_info(&fixture.memory, IMAGE, info).unwrap();
    let pc = Fixture::context(0x10).rip;
    let answer = |fixture: &mut Fixture, bytes: &[u8]| {
        fixture.memory.write(pc, bytes).unwrap();
        epilogue_at(&fixture.memory, IMAGE, pc, &entry, &decoded)
    };
    let run = |unit: &[u8], pops: usize| [unit.repeat(pops), vec![0xc3]].concat();
    for unit in [&[0x5b][..], &[0x41, 0x5c]] {
        match answer(&mut fixture, &run(unit, 64)).unwrap() {
            Some(Epilogue::Bytes { pops, .. }) => assert_eq!(pops.len(), 64),
            other => panic!("{other:?}"),
        }
        let refused = answer(&mut fixture, &run(unit, 65)).unwrap_err();
        assert!(
            format!("{refused:#}").contains("MAX_EPILOGUE_POPS (64)"),
            "{refused:#}"
        );
    }
    // From the pc to the end of the mapping, nothing but pops.
    let to_the_edge = (IMAGE + 0x4000 - pc) as usize;
    let refused = answer(&mut fixture, &vec![0x58; to_the_edge]).unwrap_err();
    assert!(
        format!("{refused:#}").contains("MAX_EPILOGUE_POPS (64)"),
        "the scan walked to the edge of the mapping: {refused:#}"
    );
}

#[test]
fn set_fpreg_with_frame_register_zero_rebases_on_rax() {
    let mut fixture = Fixture::new();
    fixture.code(&[0x90; 0x20]);
    let mut bytes = fx::unwind_info(
        1,
        0,
        4,
        None,
        &[
            fx::code(4, fx::UWOP_SET_FPREG, 0),
            fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX),
        ],
        Trailer::None,
    );
    bytes[3] = 2 << 4;
    let info = fixture.info(&bytes);
    let entry = fixture.entry(0x20, info);
    let mut context = Fixture::context(8);
    let rax = RSP + 0x1000;
    context.gpr[0] = rax;
    let unwound = virtual_unwind(
        &fixture.memory,
        IMAGE,
        context.rip,
        &entry,
        &context,
        HandlerType::None,
    )
    .unwrap();
    let rebased = rax - 0x20;
    assert_eq!(unwound.context.gpr[RBX], slot_at(rebased));
    assert_eq!(unwound.context.rip, slot_at(rebased + 8));
    assert_eq!(unwound.context.gpr[RSP_INDEX], rebased + 16);
    assert_eq!(unwound.establisher_frame, RSP, "the same zero is no frame");
}

#[test]
fn a_version_two_epilog_region_pops_by_the_slot_rule_and_consults_no_bytes() {
    // Fixture C of the oracle: push rbp; push rbx; push r12; sub rsp, 0x20;
    // then `add rsp, 0x20; pop r12; pop rbx; pop rbp; ret` — and an EPILOG
    // slot pair saying "size 9, at the end" over a body of nops so that no
    // byte could be mistaken for an epilogue.
    let mut fixture = Fixture::new();
    fixture.code(&[0x90; 19]);
    let info = fixture.info(&fx::unwind_info(
        2,
        0,
        8,
        None,
        &[
            fx::code(9, fx::UWOP_EPILOG, 1),
            fx::slot(0),
            fx::code(8, fx::UWOP_ALLOC_SMALL, 3),
            fx::code(4, fx::UWOP_PUSH_NONVOL, fx::R12),
            fx::code(2, fx::UWOP_PUSH_NONVOL, fx::RBX),
            fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
        ],
        Trailer::None,
    ));
    let entry = fixture.entry(19, info);
    let decoded = read_unwind_info(&fixture.memory, IMAGE, info).unwrap();
    assert_eq!(
        decoded.codes[0],
        UnwindCode::Epilog {
            offset: 9,
            info: 1,
            operand: 0
        }
    );

    // Outside the region: the prologue replays, nops or not.
    let unwound = fixture.unwind(&entry, 9, HandlerType::None);
    assert_eq!(unwound.context.rip, slot_at(RSP + 0x38));

    // e = 0: r12, rbx, rbp popped from the incoming rsp; the allocation is
    // not released.
    let context = Fixture::context(10);
    assert_eq!(
        epilogue_at(&fixture.memory, IMAGE, context.rip, &entry, &decoded).unwrap(),
        Some(Epilogue::Described { offset: 0 })
    );
    let unwound = fixture.unwind(&entry, 10, HandlerType::None);
    assert_eq!(unwound.context.gpr[R12], slot_at(RSP));
    assert_eq!(unwound.context.gpr[RBX], slot_at(RSP + 8));
    assert_eq!(unwound.context.gpr[RBP], slot_at(RSP + 16));
    assert_eq!(unwound.context.rip, slot_at(RSP + 24));
    assert_eq!(
        unwound.establisher_frame, RSP,
        "no frame register: the incoming rsp"
    );

    // e = 1 and 2: `pop r12` is two bytes, so it alone counts as done.
    for offset in [11, 12] {
        let unwound = fixture.unwind(&entry, offset, HandlerType::None);
        assert_eq!(
            unwound.context.gpr[R12],
            RSP + 5 * SPACING,
            "r12 untouched at {offset}"
        );
        assert_eq!(unwound.context.gpr[RBX], slot_at(RSP), "at {offset}");
        assert_eq!(unwound.context.rip, slot_at(RSP + 16), "at {offset}");
    }
    // e = 3: rbp only. e >= 4: the return address only.
    assert_eq!(
        fixture.unwind(&entry, 13, HandlerType::None).context.gpr[RBP],
        slot_at(RSP)
    );
    assert_eq!(
        fixture.unwind(&entry, 14, HandlerType::None).context.rip,
        slot_at(RSP)
    );
}

#[test]
fn version_two_distance_slots_name_further_epilogues_until_a_non_epilog_slot() {
    // A 25-byte function with two three-byte epilogues at 12 and 22, named
    // by distances 13 and 3 across two slot pairs, then a stop slot.
    let mut fixture = Fixture::new();
    fixture.code(&[0x90; 25]);
    let distance = |bytes: u16| -> u16 { ((bytes >> 8) << 12) | (6 << 8) | (bytes & 0xff) };
    let info = fixture.info(&fx::unwind_info(
        2,
        0,
        6,
        None,
        &[
            fx::code(3, fx::UWOP_EPILOG, 0),
            fx::slot(distance(13)),
            fx::code(3, fx::UWOP_EPILOG, 0),
            fx::slot(0),
            fx::code(3, fx::UWOP_EPILOG, 0),
            fx::slot(distance(1)),
            fx::code(6, fx::UWOP_ALLOC_SMALL, 3),
            fx::code(2, fx::UWOP_PUSH_NONVOL, fx::RBX),
            fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
        ],
        Trailer::None,
    ));
    let entry = fixture.entry(25, info);
    let decoded = read_unwind_info(&fixture.memory, IMAGE, info).unwrap();
    let region = |offset: u32| {
        let context = Fixture::context(offset);
        epilogue_at(&fixture.memory, IMAGE, context.rip, &entry, &decoded).unwrap()
    };
    // Distance 13: [12, 15).
    assert_eq!(region(11), None);
    assert_eq!(region(12), Some(Epilogue::Described { offset: 0 }));
    assert_eq!(region(14), Some(Epilogue::Described { offset: 2 }));
    assert_eq!(region(15), None);
    // The second pair's first slot is a distance of 3: [22, 25).
    assert_eq!(region(22), Some(Epilogue::Described { offset: 0 }));
    // Its zero second slot stops the walk: the distance 1 after it is not
    // read, so 24 is offset 2 of [22, 25), not offset 0 of [24, 27).
    assert_eq!(region(24), Some(Epilogue::Described { offset: 2 }));
}

// ===========================================================================
// The reader's refusals, and the unwinder's
// ===========================================================================

#[test]
fn the_reader_refuses_a_version_other_than_one_or_two() {
    let mut fixture = Fixture::new();
    let info = fixture.info(&fx::unwind_info(3, 0, 0, None, &[], Trailer::None));
    let error = read_unwind_info(&fixture.memory, IMAGE, info)
        .unwrap_err()
        .to_string();
    assert!(error.contains("version 3"), "{error}");
}

#[test]
fn the_reader_refuses_an_indirect_rva_by_name() {
    let fixture = Fixture::new();
    let error = read_unwind_info(&fixture.memory, IMAGE, INFO | 1)
        .unwrap_err()
        .to_string();
    assert!(error.contains("RUNTIME_FUNCTION_INDIRECT"), "{error}");
}

#[test]
fn the_reader_refuses_a_code_whose_operands_run_past_the_count() {
    let mut fixture = Fixture::new();
    // SAVE_NONVOL needs two slots; the count says one.
    let info = fixture.info(&fx::unwind_info(
        1,
        0,
        4,
        None,
        &[fx::code(4, fx::UWOP_SAVE_NONVOL, fx::RSI)],
        Trailer::None,
    ));
    let error = read_unwind_info(&fixture.memory, IMAGE, info)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("needs 2 slots and CountOfCodes is 1"),
        "{error}"
    );
}

#[test]
fn the_reader_refuses_spare_code_and_an_unknown_op_by_name() {
    let mut fixture = Fixture::new();
    let spare = fixture.info(&fx::unwind_info(
        1,
        0,
        1,
        None,
        &[fx::code(1, fx::UWOP_SPARE_CODE, 0), fx::slot(0)],
        Trailer::None,
    ));
    let error = read_unwind_info(&fixture.memory, IMAGE, spare)
        .unwrap_err()
        .to_string();
    assert!(error.contains("UWOP_SPARE_CODE"), "{error}");

    let unknown = fixture.info(&fx::unwind_info(
        1,
        0,
        1,
        None,
        &[fx::code(1, 11, 0)],
        Trailer::None,
    ));
    let error = read_unwind_info(&fixture.memory, IMAGE, unknown)
        .unwrap_err()
        .to_string();
    assert!(error.contains("op 11"), "{error}");
}

#[test]
fn the_reader_decodes_a_handler_and_a_chain_trailer() {
    let mut fixture = Fixture::new();
    let with_handler = fixture.info(&canonical::info(
        fx::UNW_FLAG_EHANDLER,
        Trailer::Handler(0x1f00, &[1, 2, 3, 4]),
    ));
    let decoded = read_unwind_info(&fixture.memory, IMAGE, with_handler).unwrap();
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.flags, fx::UNW_FLAG_EHANDLER);
    assert_eq!(decoded.size_of_prolog, canonical::SIZE_OF_PROLOG);
    assert_eq!(decoded.frame_register, Some(canonical::FRAME));
    assert_eq!(decoded.codes.len(), 5);
    assert_eq!(
        decoded.codes[0],
        UnwindCode::SaveNonvol {
            offset: 15,
            reg: fx::RSI,
            disp: 0x28
        }
    );
    assert_eq!(
        decoded.codes[2],
        UnwindCode::AllocSmall {
            offset: 6,
            size: 0x30
        }
    );
    assert_eq!(decoded.handler_rva, Some(0x1f00));
    assert_eq!(
        decoded.language_data_rva,
        Some(with_handler + 4 + 6 * 2 + 4)
    );
    assert_eq!(decoded.chained, None);

    let with_chain = fixture.info(&fx::unwind_info(
        1,
        fx::UNW_FLAG_CHAININFO,
        0,
        None,
        &[fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX)],
        Trailer::Chain(0x1000, 0x1100, 0x2000),
    ));
    let decoded = read_unwind_info(&fixture.memory, IMAGE, with_chain).unwrap();
    assert_eq!(
        decoded.chained,
        Some(PeRuntimeFunction {
            begin: 0x1000,
            end: 0x1100,
            unwind_info: 0x2000
        })
    );
    assert_eq!(decoded.handler_rva, None);
}

#[test]
fn a_pc_outside_the_entry_and_a_32_bit_context_are_refused_by_name() {
    let mut fixture = Fixture::new();
    fixture.code(&canonical::CODE);
    let info = fixture.info(&canonical::info(0, Trailer::None));
    let entry = fixture.entry(canonical::CODE.len() as u32, info);
    let error = fixture.unwind_err(&entry, canonical::CODE.len() as u32);
    assert!(error.contains("is not inside RUNTIME_FUNCTION"), "{error}");

    let context = Fixture::context(1);
    assert_eq!(context.architecture(), ProcessArchitecture::X64);
    let unwound = virtual_unwind(
        &fixture.memory,
        IMAGE,
        context.rip,
        &entry,
        &context,
        HandlerType::None,
    )
    .unwrap();
    assert_eq!(unwound.context.architecture(), ProcessArchitecture::X64);
}

#[test]
fn a_stack_page_the_memory_does_not_hold_is_an_error_naming_the_address() {
    let mut fixture = Fixture::new();
    fixture.code(&canonical::CODE);
    let info = fixture.info(&canonical::info(0, Trailer::None));
    let entry = fixture.entry(canonical::CODE.len() as u32, info);
    let mut context = Fixture::context(2);
    context.gpr[RSP_INDEX] = 0x6000_0000;
    let error = virtual_unwind(
        &fixture.memory,
        IMAGE,
        context.rip,
        &entry,
        &context,
        HandlerType::None,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("0x60000000"), "{error}");
}

/// The reader reads `CountOfCodes` slots and not one byte more (task R39
/// fix round 1, review M5: the codes are read into a stack buffer since
/// R39, and a slice of it two bytes too long survived every test, because
/// no `UNWIND_INFO` sat flush against the end of readable memory). Here
/// each one does: its last code slot is the last mapped word, with no
/// alignment slot after an odd count and no trailer, so a read past the
/// codes is a read of unmapped memory and an error.
#[test]
fn the_reader_reads_no_byte_past_the_codes() {
    let slots = [
        fx::code(4, fx::UWOP_ALLOC_SMALL, 3),
        fx::code(2, fx::UWOP_PUSH_NONVOL, fx::RBX),
        fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
    ];
    for count in 1..=slots.len() {
        let mut memory = OwnedMemory::new();
        memory
            .map(IMAGE, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        let blob = fx::unwind_info(1, 0, 4, None, &slots[..count], Trailer::None);
        // Header and codes only: an odd count's alignment slot is left off.
        let blob = &blob[..4 + 2 * count];
        let rva = 0x1000 - blob.len() as u32;
        memory.write(IMAGE + u64::from(rva), blob).unwrap();
        let decoded = read_unwind_info(&memory, IMAGE, rva).unwrap_or_else(|error| {
            panic!("{count} code(s) ending at the last mapped byte: {error:#}")
        });
        assert_eq!(decoded.codes.len(), count, "{count} code(s)");
    }
}
