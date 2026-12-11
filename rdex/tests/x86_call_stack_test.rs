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

/// Tier 2's module: `F` frameless (`push edi; sub esp, 8`, stopped at a
/// `nop`), `G` frameless calling `F`, `H` framed calling `F`, `K` calling
/// `G`, `K2` calling `H`, and `F2` whose height at its `nop` is unknown (`sub esp, eax`).
mod heights {
    use super::*;

    pub const G: u64 = MODULE + 0x100;
    /// Just past `call F` in `G`.
    pub const AFTER_F_IN_G: u64 = MODULE + 0x107;
    pub const H: u64 = MODULE + 0x180;
    /// Just past `call F` in `H`.
    pub const AFTER_F_IN_H: u64 = MODULE + 0x189;
    pub const F: u64 = MODULE + 0x200;
    /// `F`'s `nop`, at height 12.
    pub const IN_F: u64 = F + 4;
    pub const F2: u64 = MODULE + 0x240;
    /// `F2`'s `nop`, at an unknown height.
    pub const IN_F2: u64 = F2 + 3;
    /// Just past `call G` in `K`.
    pub const AFTER_G_IN_K: u64 = MODULE + 0x305;
    /// Just past `call H` in `K2`.
    pub const AFTER_H_IN_K2: u64 = MODULE + 0x325;

    fn call(at: u64, target: u64) -> Vec<u8> {
        let mut bytes = vec![0xE8];
        bytes.extend_from_slice(&(target.wrapping_sub(at + 5) as u32).to_le_bytes());
        bytes
    }

    /// The module code on [`memory`]'s, and an empty stack page.
    pub fn image() -> OwnedMemory {
        let mut image = memory();
        // G: push ebx; push eax; call F; pop ebx; ret
        let mut g = vec![0x53, 0x50];
        g.extend(call(G + 2, F));
        g.extend([0x5B, 0xC3]);
        image.write_code(G, &g).unwrap();
        // H: push ebp; mov ebp, esp; push eax; call F; leave; ret
        let mut h = vec![0x55, 0x8B, 0xEC, 0x50];
        h.extend(call(H + 4, F));
        h.extend([0xC9, 0xC3]);
        image.write_code(H, &h).unwrap();
        // F: push edi; sub esp, 8; nop; add esp, 8; pop edi; ret 4
        image
            .write_code(
                F,
                &[
                    0x57, 0x83, 0xEC, 0x08, 0x90, 0x83, 0xC4, 0x08, 0x5F, 0xC2, 0x04, 0x00,
                ],
            )
            .unwrap();
        // F2: push edi; sub esp, eax; nop; ... (never decoded further)
        image
            .write_code(
                F2,
                &[
                    0x57, 0x2B, 0xE0, 0x90, 0x8B, 0x7D, 0xFC, 0xC9, 0xC2, 0x04, 0x00,
                ],
            )
            .unwrap();
        // K: call G; ret
        let mut k = call(MODULE + 0x300, G);
        k.push(0xC3);
        image.write_code(MODULE + 0x300, &k).unwrap();
        // K2: call H; ret
        let mut k2 = call(MODULE + 0x320, H);
        k2.push(0xC3);
        image.write_code(MODULE + 0x320, &k2).unwrap();
        for slot in (0..0x1000).step_by(4) {
            image.write_u32(STACK + slot, 0).unwrap();
        }
        image
    }

    pub fn put(image: &mut OwnedMemory, slot: u64, value: u64) {
        image.write_u32(STACK + slot, value as u32).unwrap();
    }
}

/// A frameless function under a frameless caller: the chain cannot see
/// either, and the height decoded from each caller's entry to its call
/// site puts each return address at one exact slot. A stale return into
/// the same caller at another slot, and a return into a function that
/// never reaches the frame's PC, are both passed over.
#[test]
fn a_frameless_caller_is_found_at_the_slot_its_stack_height_gives() {
    use heights::*;
    let mut image = image();
    // F's frame from ESP = STACK+0x100: 8 bytes of locals, the saved EDI,
    // then the return into G.
    put(&mut image, 0x100, AFTER_G_IN_K); // a decoy in a local
    put(&mut image, 0x104, AFTER_F_IN_G); // a stale return, wrong slot
    put(&mut image, 0x10C, AFTER_F_IN_G);
    // G's frame from 0x110: the pushed argument and EBX, then into K.
    put(&mut image, 0x118, AFTER_G_IN_K);
    let frames = walk_on(
        &image,
        &context(IN_F, STACK + 0x100, 0),
        &CallStackOptions::new(64),
    );
    let shape: Vec<_> = frames
        .iter()
        .take(3)
        .map(|f| (f.rip, f.rsp, f.how))
        .collect();
    assert_eq!(
        shape,
        [
            (IN_F, STACK + 0x100, FrameKind::Context),
            (AFTER_F_IN_G, STACK + 0x110, FrameKind::StackHeight),
            (AFTER_G_IN_K, STACK + 0x11C, FrameKind::StackHeight),
        ],
        "{frames:#x?}"
    );
    // Heuristic until measured against a compiler's `/Oy` code.
    assert!(FrameKind::StackHeight.is_heuristic());
}

/// A framed caller saved the entry EBP: the frame below it gets that EBP
/// back from the slot, so the chain continues correctly under it.
#[test]
fn the_callers_ebp_is_read_back_from_the_slot_it_was_saved_to() {
    use heights::*;
    let mut image = image();
    put(&mut image, 0x10C, AFTER_F_IN_H);
    // H's frame from 0x110: the argument, the saved EBP, then into K2.
    put(&mut image, 0x114, STACK + 0x180);
    put(&mut image, 0x118, AFTER_H_IN_K2);
    // A chain link the restored EBP leads to.
    put(&mut image, 0x180, 0);
    put(&mut image, 0x184, RETURN_1);
    let frames = walk_on(
        &image,
        // EBP is H's own: `mov ebp, esp` after its `push ebp`.
        &context(IN_F, STACK + 0x100, STACK + 0x114),
        &CallStackOptions::new(64),
    );
    let shape: Vec<_> = frames.iter().map(|f| (f.rip, f.rsp, f.how)).collect();
    assert_eq!(
        shape,
        [
            (IN_F, STACK + 0x100, FrameKind::Context),
            (AFTER_F_IN_H, STACK + 0x110, FrameKind::StackHeight),
            (AFTER_H_IN_K2, STACK + 0x11C, FrameKind::StackHeight),
            // Only reachable from the restored EBP: the thread's own EBP
            // (0x114) leads back to 0x11C, which is no progress.
            (RETURN_1, STACK + 0x188, FrameKind::FramePointerChain),
        ],
        "{frames:#x?}"
    );
}

/// F2's height at the context is unknown (`sub esp, eax`), so the caller is
/// not found from its entry; decoded forward, F2 leaves through `leave; ret
/// 4`, which reads the return address from `ebp + 4` whatever ESP was: the
/// forward step finds the caller there (the slot the chain would read), and
/// tier 2 goes on below it, at the call site before that return address.
#[test]
fn an_unknown_height_is_left_forward_through_leave_and_tier_2_goes_on_below() {
    use heights::*;
    let mut image = image();
    // The slots tier 2 would accept were F2's height known.
    put(&mut image, 0x10C, AFTER_F_IN_G);
    put(&mut image, 0x118, AFTER_G_IN_K);
    put(&mut image, 0x200, 0);
    put(&mut image, 0x204, AFTER_F_IN_G);
    // G's caller, G's height 8 above the chain frame's ESP 0x208.
    put(&mut image, 0x210, AFTER_G_IN_K);
    let frames = walk_on(
        &image,
        &context(IN_F2, STACK + 0x100, STACK + 0x200),
        &CallStackOptions::new(64),
    );
    assert_eq!(
        (frames[1].rip, frames[1].rsp, frames[1].how),
        (AFTER_F_IN_G, STACK + 0x208, FrameKind::StackHeight),
        "{frames:#x?}"
    );
    assert_eq!(
        (frames[2].rip, frames[2].rsp, frames[2].how),
        (AFTER_G_IN_K, STACK + 0x214, FrameKind::StackHeight),
        "{frames:#x?}"
    );
    // Not taken from the decoy 0x118 above the context: F2's height there
    // is not known.
    assert!(
        frames.iter().all(|f| f.rsp != STACK + 0x11C),
        "{frames:#x?}"
    );
}

/// A context on the `ret` of a helper that moved its own return address
/// (`__SEH_prolog4`, `_chkstk`): the word at ESP is still where it returns,
/// but not where the caller's `call` put it, so nothing below that frame is
/// exact and tier 2 is not tried there (review finding 2).
#[test]
fn below_a_ret_whose_function_does_not_pop_exactly_that_nothing_is_exact() {
    use heights::*;
    let mut image = image();
    // P (0x280): pop eax; sub esp, 8; push eax; ret — `_chkstk`'s shape:
    // it returns to its caller with 8 more bytes on the stack.
    const P: u64 = MODULE + 0x280;
    image
        .write_code(P, &[0x58, 0x83, 0xEC, 0x08, 0x50, 0xC3])
        .unwrap();
    // G3 (0x2C0): call P; push eax; call F; ret — after P returns, its
    // frame sits 8 bytes lower than a plain `call` leaves.
    let mut g3 = vec![0xE8];
    g3.extend_from_slice(&((P as u32).wrapping_sub(0x102C5)).to_le_bytes());
    g3.extend([0xC3]);
    image.write_code(MODULE + 0x2C0, &g3).unwrap();
    // Standing on P's `ret`, ESP = 0x100: [0x100] = the return into G3.
    put(&mut image, 0x100, MODULE + 0x2C5);
    // K4 (0x360): call G3; ret. Its return at 0x104 is where tier 2 would
    // take G3's caller were the ret frame's slot trusted (G3's height at its
    // call site is 0, so the slot would be 0x104); the real frame is 8
    // bytes higher.
    let mut k4 = vec![0xE8];
    k4.extend_from_slice(&(0x102C0u32.wrapping_sub(0x10365)).to_le_bytes());
    k4.push(0xC3);
    image.write_code(MODULE + 0x360, &k4).unwrap();
    put(&mut image, 0x104, MODULE + 0x365);
    let frames = walk_on(
        &image,
        &context(P + 5, STACK + 0x100, 0),
        &CallStackOptions::new(64),
    );
    assert_eq!(frames[1].how, FrameKind::LeafReturn, "{frames:#x?}");
    assert!(
        frames.iter().all(|f| f.how != FrameKind::StackHeight),
        "{frames:#x?}"
    );
}

/// Decoded forward from the context, F3 restores EBP from a word it pushes
/// after the context's point (`mov ebp, esp; push ebp; pop ebp; ret`): the
/// dump's copy of that word, below ESP, is stale, so the caller's EBP is
/// not known, not read from it (review finding 4). Read from it, the stale
/// word would prove a planted frame below K3.
#[test]
fn a_word_popped_from_below_the_stack_pointer_is_not_the_callers_ebp() {
    use heights::*;
    const K3: u64 = MODULE + 0x3A0;
    const F3: u64 = MODULE + 0x3C0;
    const K4: u64 = MODULE + 0x3E0;
    let mut image = image();
    // K3: push ebp; mov ebp, esp; sub esp, eax; call eax; leave; ret
    image
        .write_code(K3, &[0x55, 0x8B, 0xEC, 0x2B, 0xE0, 0xFF, 0xD0, 0xC9, 0xC3])
        .unwrap();
    // F3: nop; mov ebp, esp; push ebp; pop ebp; ret
    image
        .write_code(F3, &[0x90, 0x8B, 0xEC, 0x55, 0x5D, 0xC3])
        .unwrap();
    // K4: call K3; ret
    let mut k4 = vec![0xE8];
    k4.extend_from_slice(&((K3.wrapping_sub(K4 + 5)) as u32).to_le_bytes());
    k4.push(0xC3);
    image.write_code(K4, &k4).unwrap();
    put(&mut image, 0xFC, STACK + 0x200); // stale, below ESP
    put(&mut image, 0x100, K3 + 7); // F3 returns into K3
    put(&mut image, 0x204, K4 + 5); // planted
    let frames = walk_on(
        &image,
        &context(F3, STACK + 0x100, 0),
        &CallStackOptions::new(64),
    );
    assert_eq!(
        (frames[1].rip, frames[1].rsp, frames[1].how),
        (K3 + 7, STACK + 0x104, FrameKind::StackHeight),
        "{frames:#x?}"
    );
    assert!(
        frames.iter().all(|f| f.rsp != STACK + 0x208),
        "{frames:#x?}"
    );
}
