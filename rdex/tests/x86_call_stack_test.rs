//! The x86 call-stack walk (x86-parity B.1), host-free: the validated `EBP`
//! chain on hand-built memory, every rule it checks a named stop.
//!
//! The host comparison (a WoW64 child walked by `dbghelp`'s `StackWalk64`)
//! is `x86_call_stack_host_oracle.rs`.

use rdex::{CallStackOptions, Frame, FrameKind, ModuleHit, ThreadContext, UnwindTables, WalkStop};
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

const MODULE: u64 = 0x1_0000;
const STACK: u64 = 0x7_0000;
/// Just past `call rel32` at `MODULE + 0x10`.
const RETURN_1: u64 = MODULE + 0x15;
/// Just past `call rel32` at `MODULE + 0x20`.
const RETURN_2: u64 = MODULE + 0x25;
/// In the module, but after a `nop` run: no call ends there.
const NOT_AFTER_A_CALL: u64 = MODULE + 0x38;
/// Where frame 0 stopped.
const PC: u64 = MODULE + 0x40;

/// The module page (two calls, a `nop` run) and a stack page with a
/// two-link chain:
///
/// ```text
/// STACK+0x20: saved EBP = STACK+0x40 | STACK+0x24: RETURN_1
/// STACK+0x40: saved EBP = 0          | STACK+0x44: RETURN_2
/// ```
fn memory() -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(MODULE, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    memory
        .write_code(MODULE + 0x10, &[0xe8, 0, 0, 0, 0, 0xc3])
        .unwrap();
    memory
        .write_code(MODULE + 0x20, &[0xe8, 0, 0, 0, 0, 0xc3])
        .unwrap();
    memory.write_code(MODULE + 0x30, &[0x90; 0x10]).unwrap();
    memory
        .map(STACK, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    for (slot, value) in [
        (0x20, STACK + 0x40),
        (0x24, RETURN_1),
        (0x40, 0),
        (0x44, RETURN_2),
    ] {
        memory.write_u32(STACK + slot, value as u32).unwrap();
    }
    memory
}

fn modules(pc: u64) -> Option<ModuleHit> {
    (MODULE..MODULE + 0x1000).contains(&pc).then(|| ModuleHit {
        name: "fixture32.dll".into(),
        base: MODULE,
        offset: pc - MODULE,
    })
}

fn context(eip: u64, esp: u64, ebp: u64) -> ThreadContext {
    let mut context = ThreadContext::new_x86(1, 0);
    context.rip = eip;
    context.gpr[4] = esp;
    context.gpr[5] = ebp;
    context
}

fn walk_on(
    memory: &OwnedMemory,
    context: &ThreadContext,
    options: &CallStackOptions,
) -> Vec<Frame> {
    rdex::call_stack_with(
        memory,
        &modules,
        context,
        &UnwindTables::new(),
        &[],
        options,
    )
    .expect("an x86 context is walked")
}

fn walk(eip: u64, esp: u64, ebp: u64, options: &CallStackOptions) -> Vec<Frame> {
    walk_on(&memory(), &context(eip, esp, ebp), options)
}

#[test]
fn the_chain_is_followed_to_a_zero_saved_ebp() {
    let frames = walk(PC, STACK + 0x10, STACK + 0x20, &CallStackOptions::new(64));
    let shape: Vec<_> = frames.iter().map(|f| (f.rip, f.rsp, f.how)).collect();
    assert_eq!(
        shape,
        [
            (PC, STACK + 0x10, FrameKind::Context),
            (RETURN_1, STACK + 0x28, FrameKind::FramePointerChain),
            (RETURN_2, STACK + 0x48, FrameKind::FramePointerChain),
        ],
        "{frames:#x?}"
    );
    assert_eq!(frames[2].stop, Some(WalkStop::EndOfStack));
    assert!(frames[1..].iter().all(|f| f.how.is_heuristic()));
    assert!(!FrameKind::Context.is_heuristic());
    assert_eq!(frames[1].module.as_ref().map(|m| m.base), Some(MODULE));
    assert!(frames.iter().all(|f| f.function.is_none()));
}

#[test]
fn the_process_trait_door_walks_x86_the_same_way() {
    struct NoProcess;
    impl rdex::ProcessTrait for NoProcess {
        fn get_module_by_name(&self, _: &str) -> Option<rdex::ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<rdex::ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(&self, pc: u64) -> Option<ModuleHit> {
            modules(pc)
        }
        fn create_memory(&self) -> anyhow::Result<rdex::process_trait::VmMemory> {
            anyhow::bail!("not used")
        }
        fn get_teb_address(&self) -> anyhow::Result<u64> {
            anyhow::bail!("not used")
        }
        fn get_architecture(&self) -> rdex::ProcessArchitecture {
            rdex::ProcessArchitecture::X86
        }
    }
    let memory = memory();
    let context = context(PC, STACK + 0x10, STACK + 0x20);
    let frames = rdex::call_stack(&memory, &NoProcess, &context, &|_| None, &[], 64).unwrap();
    assert_eq!(
        frames,
        walk_on(&memory, &context, &CallStackOptions::new(64))
    );
}

#[test]
fn a_zero_ebp_in_the_threads_own_context_is_a_named_stop_not_the_end() {
    let frames = walk(PC, STACK + 0x10, 0, &CallStackOptions::new(64));
    assert_eq!(frames.len(), 1, "{frames:#x?}");
    let stop = frames[0].stop.clone().unwrap();
    assert!(
        matches!(stop, WalkStop::FramePointerInvalid { ebp: 0, .. }),
        "{stop:?}"
    );
    assert_eq!(stop.code(), Some("PE0072"));
}

#[test]
fn an_ebp_below_the_stack_pointer_or_misaligned_is_refused_by_rule() {
    for (ebp, rule) in [
        (STACK + 0x8, "below the frame's stack pointer"),
        (STACK + 0x22, "not 4-aligned"),
    ] {
        let frames = walk(PC, STACK + 0x10, ebp, &CallStackOptions::new(64));
        match &frames[0].stop {
            Some(WalkStop::FramePointerInvalid { ebp: seen, reason }) => {
                assert_eq!(*seen, ebp);
                assert!(reason.contains(rule), "{reason}");
            }
            other => panic!("{ebp:#x}: {other:?}"),
        }
    }
}

#[test]
fn an_ebp_off_the_known_stack_is_refused() {
    let frames = walk(
        PC,
        STACK + 0x10,
        STACK + 0x20,
        &CallStackOptions::new(64).stack(Some((STACK, STACK + 0x24))),
    );
    assert!(
        matches!(
            &frames[0].stop,
            Some(WalkStop::FramePointerInvalid { reason, .. }) if reason.contains("not on the thread's stack")
        ),
        "{frames:#x?}"
    );
}

#[test]
fn a_saved_ebp_that_does_not_climb_is_refused() {
    let mut memory = memory();
    memory
        .write_u32(STACK + 0x20, (STACK + 0x10) as u32)
        .unwrap();
    let frames = walk_on(
        &memory,
        &context(PC, STACK + 0x10, STACK + 0x20),
        &CallStackOptions::new(64),
    );
    assert_eq!(frames.len(), 1, "{frames:#x?}");
    assert!(
        matches!(
            &frames[0].stop,
            Some(WalkStop::FramePointerInvalid { ebp, reason }) if *ebp == STACK + 0x10 && reason.contains("does not climb")
        ),
        "{frames:#x?}"
    );
}

#[test]
fn a_return_address_that_follows_no_call_or_is_in_no_module_is_refused() {
    for address in [NOT_AFTER_A_CALL, 0x5000_0000] {
        let mut memory = memory();
        memory.write_u32(STACK + 0x24, address as u32).unwrap();
        let frames = walk_on(
            &memory,
            &context(PC, STACK + 0x10, STACK + 0x20),
            &CallStackOptions::new(64),
        );
        assert_eq!(frames.len(), 1, "{frames:#x?}");
        assert_eq!(frames[0].stop, Some(WalkStop::NotAfterACall { address }));
    }
}

#[test]
fn the_asked_for_scan_reads_four_byte_slots() {
    // The context's EBP is zero (a named stop); the scan finds RETURN_1 in
    // the slot at STACK + 0x24, four bytes past the saved EBP.
    let frames = walk(PC, STACK + 0x14, 0, &CallStackOptions::new(2).scan(true));
    assert_eq!(frames.len(), 2, "{frames:#x?}");
    assert_eq!(frames[1].how, FrameKind::ScannedReturnAddress);
    assert_eq!((frames[1].rip, frames[1].rsp), (RETURN_1, STACK + 0x28));
    assert_eq!(frames[1].stop, Some(WalkStop::MaxFrames { max: 2 }));
}

#[test]
fn max_frames_is_a_named_stop() {
    let frames = walk(PC, STACK + 0x10, STACK + 0x20, &CallStackOptions::new(2));
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[1].stop, Some(WalkStop::MaxFrames { max: 2 }));
}

/// A thread parked in a frameless system-call stub stands on its `ret`:
/// `[esp]` is the return address by that instruction's definition, so the
/// caller is a proven frame (`LeafReturn`), and the chain resumes from the
/// context's EBP, which the stub never touched. `ret imm16` pops its count;
/// `rep ret` is the same instruction; `66 C3` pops two bytes and is not a
/// call's return, so it is left to the chain.
#[test]
fn a_context_standing_on_a_ret_returns_to_esp_as_a_proven_frame() {
    const RET_AT: u64 = MODULE + 0x60;
    for (bytes, popped) in [
        (&[0xC2u8, 0x0C, 0x00][..], 0x0C),
        (&[0xC3][..], 0),
        (&[0xF3, 0xC3][..], 0),
    ] {
        let mut image = memory();
        image.write_code(RET_AT, bytes).unwrap();
        image.write_u32(STACK + 0x10, RETURN_1 as u32).unwrap();
        let frames = walk_on(
            &image,
            &context(RET_AT, STACK + 0x10, STACK + 0x40),
            &CallStackOptions::new(64),
        );
        let shape: Vec<_> = frames.iter().map(|f| (f.rip, f.rsp, f.how)).collect();
        assert_eq!(
            shape,
            [
                (RET_AT, STACK + 0x10, FrameKind::Context),
                (RETURN_1, STACK + 0x14 + popped, FrameKind::LeafReturn),
                (RETURN_2, STACK + 0x48, FrameKind::FramePointerChain),
            ],
            "{bytes:x?}: {frames:#x?}"
        );
        assert!(!frames[1].how.is_heuristic());
        assert_eq!(frames[2].stop, Some(WalkStop::EndOfStack));
    }

    // `66 C3` is not a call's return: the chain walks from EBP instead.
    let mut image = memory();
    image.write_code(RET_AT, &[0x66, 0xC3]).unwrap();
    image.write_u32(STACK + 0x10, RETURN_1 as u32).unwrap();
    let frames = walk_on(
        &image,
        &context(RET_AT, STACK + 0x10, STACK + 0x40),
        &CallStackOptions::new(64),
    );
    assert_eq!(frames[1].how, FrameKind::FramePointerChain, "{frames:#x?}");
    assert_eq!(frames[1].rip, RETURN_2);

    // `push target; ret` is a jump, not a return: a target that follows no
    // `call` is not taken as the caller; the chain walks from EBP instead.
    let mut image = memory();
    image.write_code(RET_AT, &[0xC3]).unwrap();
    image
        .write_u32(STACK + 0x10, NOT_AFTER_A_CALL as u32)
        .unwrap();
    let frames = walk_on(
        &image,
        &context(RET_AT, STACK + 0x10, STACK + 0x40),
        &CallStackOptions::new(64),
    );
    assert_eq!(frames[1].how, FrameKind::FramePointerChain, "{frames:#x?}");
    assert_eq!(frames[1].rip, RETURN_2);
    assert!(frames.iter().all(|f| f.rip != NOT_AFTER_A_CALL));

    // A `ret` whose `[esp]` is unreadable is a named stop, not a guess.
    let mut image = memory();
    image.write_code(RET_AT, &[0xC3]).unwrap();
    let frames = walk_on(
        &image,
        &context(RET_AT, 0x5000_0000, STACK + 0x40),
        &CallStackOptions::new(64),
    );
    assert_eq!(frames.len(), 1);
    assert_eq!(
        frames[0].stop,
        Some(WalkStop::ReturnAddressUnreadable { rsp: 0x5000_0000 })
    );
}

/// The rule reads only the thread's own registers: a later frame whose PC
/// happens to be a `ret` is still walked by the chain, because the chain's
/// ESP for it is an estimate, not the register.
#[test]
fn only_the_context_frame_is_read_as_standing_on_a_ret() {
    let mut image = memory();
    // Make RETURN_1's byte a `ret`: `call rel32; ret` is real code.
    // (`memory()` already has `C3` right after each call.)
    image.write_u32(STACK + 0x10, 0).unwrap();
    let frames = walk_on(
        &image,
        &context(PC, STACK + 0x10, STACK + 0x20),
        &CallStackOptions::new(64),
    );
    assert_eq!(frames[1].rip, RETURN_1);
    assert_eq!(frames[2].how, FrameKind::FramePointerChain, "{frames:#x?}");
    assert_eq!(frames[2].rip, RETURN_2);
}
