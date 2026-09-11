//! Code that changes under the engine, and an engine that runs the new bytes.
//!
//! remu64 caches decoded instructions by address (`engine::decode_cache`). The
//! whole risk of doing that is invisible: **a cache that is never invalidated
//! passes every test in this suite that does not rewrite code under the
//! engine**, which is all 2400+ of the others. It would go green everywhere and
//! be wrong on exactly the workload this emulator exists for — an obfuscator
//! rewriting its own bytecode is what VMProtect *is*.
//!
//! So this file is the instrument that can fail. Every test here executes an
//! address, changes the bytes at it, and executes it again, and each one is
//! written so that a cache which answered from its first decode gives a
//! *different and checkable* answer rather than merely a slower one.
//!
//! # The paths a rewrite can take, and the one that made the design
//!
//! [`Engine::memory`] is a public field over a public trait, so the ways guest
//! code can change are not a list the engine controls. The ones below are
//! exercised here by name:
//!
//! * `MemoryTrait::write` — the ordinary permission-checked store, from a host
//!   between runs and from the guest's own `mov [addr], imm`.
//! * `MemoryTrait::write_code` — the writer that ignores `Permission`, on a
//!   page mapped without `WRITE` at all.
//! * `MemoryTrait::find_region_mut` — a `&mut [u8]` handed straight out, which
//!   by its own documentation "bypasses `permissions` entirely" and looks
//!   nothing like a call anything could hook.
//! * `MemoryTrait::unmap` and `map` — the bytes leave and different ones
//!   arrive at the same address.
//! * `MemoryTrait::protect` — the bytes stay and the right to execute them
//!   does not.
//! * `CowMemory`'s overlay — a page read from the base, then copied into the
//!   overlay by a write, has the same address and different bytes; and
//!   `reset_to_base` moves it back.
//! * A `HookManager`, which holds `&mut Engine` and therefore holds all of the
//!   above, from inside the run.
//!
//! That last one is why the cache validates the bytes on every hit instead of
//! keeping a list of events to flush on: there is no complete list to keep.
//!
//! # Two shapes that are about the cache rather than about memory
//!
//! * **A patch that changes an instruction's length** re-parses the stream, so
//!   RIP has to land somewhere else afterwards. A cache that returned the old
//!   `Instruction` would be wrong about *where the next instruction starts*,
//!   not only about what this one does.
//! * **A page-straddling instruction** is fetched in two chunks from two pages.
//!   A hit must not be answerable from the first chunk alone, or unmapping the
//!   continuation page between two executions would stop faulting.

use remu64::hooks::HookManager;
use remu64::memory::MemoryTrait;
use std::rc::Rc;

use remu64::{
    AccessKind, CowMemory, EmulatorError, Engine, EngineMode, HookAction, OwnedMemory, Permission,
    Register, Result,
};

/// Where every workload here is mapped.
const CODE: u64 = 0x1000;
/// The page directly after [`CODE`]; a straddling instruction runs into it.
const CODE_TAIL: u64 = 0x2000;
/// Four bytes short of the page end, so anything longer than four bytes placed
/// here is fetched in two chunks from two pages.
const STRADDLE: u64 = CODE_TAIL - 4;

/// `inc rax`, three bytes.
const INC_RAX: [u8; 3] = [0x48, 0xFF, 0xC0];
/// `inc rbx`, three bytes, differing from [`INC_RAX`] in its last byte only.
const INC_RBX: [u8; 3] = [0x48, 0xFF, 0xC3];

/// An engine with `code` mapped at [`CODE`] under `perms`, and the page after
/// it mapped the same way so that a straddle has somewhere to go.
fn engine_with(code: &[u8], perms: Permission) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE, 0x2000, Permission::ALL)
        .expect("map two code pages");
    engine.memory.write_code(CODE, code).expect("seed the code");
    engine
        .memory
        .protect(CODE, 0x2000, perms)
        .expect("apply the requested permissions");
    engine
}

/// Run `count` instructions from `start`, expecting success.
fn run(engine: &mut Engine<OwnedMemory>, start: u64, count: usize) {
    engine
        .emu_start(start, 0, 0, count)
        .expect("the workload runs to its instruction limit");
}

#[test]
fn a_host_write_between_two_runs_changes_what_executes() {
    // The plainest shape there is, and the one with no hook anywhere in it:
    // `Engine::memory` is a public field, so this write is invisible to the
    // engine until the bytes are read again.
    let mut engine = engine_with(&INC_RAX, Permission::ALL);

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);
    assert_eq!(engine.reg_read(Register::RBX), 0);

    engine
        .memory
        .write(CODE, &INC_RBX)
        .expect("the code page is writable");

    run(&mut engine, CODE, 1);
    assert_eq!(
        engine.reg_read(Register::RAX),
        1,
        "the second run executed the cached `inc rax` instead of the bytes that are there now"
    );
    assert_eq!(engine.reg_read(Register::RBX), 1);
}

#[test]
fn write_code_changes_what_executes_on_a_page_with_no_write_permission() {
    // `write_code` ignores `Permission` on purpose — it is how a host seeds a
    // code page — so this rewrite happens on a page the guest could not have
    // written to itself.
    let mut engine = engine_with(&INC_RAX, Permission::READ | Permission::EXEC);

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);

    engine
        .memory
        .write_code(CODE, &INC_RBX)
        .expect("write_code ignores permissions");

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);
    assert_eq!(engine.reg_read(Register::RBX), 1);
}

#[test]
fn a_write_through_find_region_mut_changes_what_executes() {
    // The path with no `write` call in it at all. `MemoryRegionMut::data` is a
    // `&mut [u8]` the trait hands out, and writing through it is documented as
    // bypassing permissions entirely — so nothing about this resembles an event
    // the engine could have hooked.
    let mut engine = engine_with(&INC_RAX, Permission::ALL);

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);

    {
        let region = engine
            .memory
            .find_region_mut(CODE)
            .expect("the code page is mapped");
        let offset = region.offset(CODE);
        region.data[offset..offset + INC_RBX.len()].copy_from_slice(&INC_RBX);
    }

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);
    assert_eq!(engine.reg_read(Register::RBX), 1);
}

#[test]
fn the_guest_rewriting_its_own_loop_body_takes_effect_on_the_next_iteration() {
    // Self-modifying code inside a *single* run, which is the shape the cache
    // exists to be correct about and the one no other test in this suite has.
    //
    //   0x1000  48 FF C0                 inc rax          <- the target
    //   0x1003  C6 04 25 02 10 00 00 C3  mov byte [0x1002], 0xC3
    //   0x100B  48 FF C9                 dec rcx
    //   0x100E  75 F0                    jnz 0x1000
    //   0x1010                           (the `until` address)
    //
    // The store turns `inc rax` into `inc rbx` by rewriting one byte of it, so
    // the second iteration of the loop runs a different instruction at the same
    // address than the first did.
    let mut code = Vec::new();
    code.extend_from_slice(&INC_RAX);
    code.extend_from_slice(&[0xC6, 0x04, 0x25, 0x02, 0x10, 0x00, 0x00, 0xC3]);
    code.extend_from_slice(&[0x48, 0xFF, 0xC9]);
    code.extend_from_slice(&[0x75, 0xF0]);
    assert_eq!(code.len(), 0x10, "the jnz displacement assumes this layout");

    let mut engine = engine_with(&code, Permission::ALL);
    engine.reg_write(Register::RCX, 2);

    engine
        .emu_start(CODE, CODE + 0x10, 0, 0)
        .expect("the loop reaches its `until` address");

    assert_eq!(
        engine.reg_read(Register::RAX),
        1,
        "the second iteration re-ran the cached `inc rax` instead of the `inc rbx` it wrote"
    );
    assert_eq!(engine.reg_read(Register::RBX), 1);
    assert_eq!(engine.reg_read(Register::RCX), 0);
}

/// Rewrites the instruction at [`CODE`] the first time it is about to execute.
///
/// A `HookManager` holds `&mut Engine`, and therefore holds `engine.memory`.
/// This is the path that makes an invalidation list impossible to keep
/// complete: the engine has no way to know the hook it just called wrote code.
struct PatchOnFirstVisit {
    patched: bool,
}

impl HookManager<OwnedMemory> for PatchOnFirstVisit {
    fn on_code(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        _size: usize,
    ) -> Result<HookAction> {
        if address == CODE && !self.patched {
            self.patched = true;
            engine.memory.write_code(CODE, &INC_RBX)?;
        }
        Ok(HookAction::Continue)
    }
}

#[test]
fn a_hook_rewriting_code_mid_run_takes_effect_on_the_next_visit() {
    //   0x1000  48 FF C0   inc rax      <- the hook rewrites this
    //   0x1003  48 FF C9   dec rcx
    //   0x1006  75 F8      jnz 0x1000
    //   0x1008             (the `until` address)
    let mut code = Vec::new();
    code.extend_from_slice(&INC_RAX);
    code.extend_from_slice(&[0x48, 0xFF, 0xC9]);
    code.extend_from_slice(&[0x75, 0xF8]);
    assert_eq!(code.len(), 8, "the jnz displacement assumes this layout");

    let mut engine = engine_with(&code, Permission::ALL);
    engine.reg_write(Register::RCX, 2);

    let mut hooks = PatchOnFirstVisit { patched: false };
    engine
        .emu_start_with_hooks(CODE, CODE + 8, 0, 0, &mut hooks)
        .expect("the loop reaches its `until` address");

    // `on_code` runs after the decode and before the execution, so the first
    // iteration still runs the `inc rax` it had already decoded.
    assert_eq!(
        engine.reg_read(Register::RAX),
        1,
        "the second iteration re-ran the cached `inc rax` the hook had overwritten"
    );
    assert_eq!(engine.reg_read(Register::RBX), 1);
}

#[test]
fn a_patch_that_shortens_an_instruction_moves_where_the_next_one_starts() {
    // `48 FF C0` is one three-byte `inc rax`. Overwrite the first byte with
    // `0x90` and the same three bytes are two instructions: a one-byte `nop`
    // and a two-byte `inc eax`. A cache that answered with the old
    // `Instruction` would be wrong about RIP, not only about the semantics —
    // and from there the whole instruction stream is off by two bytes.
    let mut engine = engine_with(&INC_RAX, Permission::ALL);

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);
    assert_eq!(engine.cpu.rip, CODE + 3);

    engine
        .memory
        .write(CODE, &[0x90])
        .expect("the code page is writable");

    run(&mut engine, CODE, 1);
    assert_eq!(
        engine.cpu.rip,
        CODE + 1,
        "the run advanced by the cached instruction's length rather than the nop's"
    );
    assert_eq!(
        engine.reg_read(Register::RAX),
        1,
        "a nop incremented RAX, which means the old decode executed"
    );
}

#[test]
fn the_instruction_pointer_is_part_of_the_key() {
    // `lea rax, [rip+0]` decodes to a different *value* at every address while
    // being the same seven bytes everywhere, and 0x1000 and 0x2000 land in the
    // same direct-mapped slot. So this fails for a cache keyed on the bytes
    // alone, and for one whose slot tag does not carry the address.
    const LEA_RAX_RIP: [u8; 7] = [0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00];

    let mut engine = engine_with(&LEA_RAX_RIP, Permission::ALL);
    engine
        .memory
        .write_code(CODE_TAIL, &LEA_RAX_RIP)
        .expect("seed the second page");

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), CODE + 7);

    run(&mut engine, CODE_TAIL, 1);
    assert_eq!(engine.reg_read(Register::RAX), CODE_TAIL + 7);

    // And back, which is the direction that catches an entry evicted by its
    // alias and then answered from anyway.
    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), CODE + 7);
}

#[test]
fn a_cow_overlay_write_changes_what_executes_and_so_does_resetting_it() {
    // The page is read from the base on the first run. The write copies it into
    // the overlay, so the *same address* now has different bytes with no map,
    // unmap or protect anywhere in the story — and `reset_to_base` throws the
    // overlay away and puts the base's bytes back.
    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(CODE, 0x2000, Permission::ALL).expect("map a base");
    base.write_code(CODE, &INC_RAX).expect("seed the base");

    let mut engine = Engine::new_memory(EngineMode::Mode64, CowMemory::new(base));

    engine
        .emu_start(CODE, 0, 0, 1)
        .expect("the base page executes");
    assert_eq!(engine.reg_read(Register::RAX), 1);
    assert_eq!(engine.reg_read(Register::RBX), 0);

    engine
        .memory
        .write(CODE, &INC_RBX)
        .expect("the write promotes the page into the overlay");
    engine
        .emu_start(CODE, 0, 0, 1)
        .expect("the overlay page executes");
    assert_eq!(
        engine.reg_read(Register::RAX),
        1,
        "the run executed the base's bytes after the overlay replaced them"
    );
    assert_eq!(engine.reg_read(Register::RBX), 1);

    engine.memory.reset_to_base();
    engine
        .emu_start(CODE, 0, 0, 1)
        .expect("the base page executes again");
    assert_eq!(
        engine.reg_read(Register::RAX),
        2,
        "the run executed the overlay's bytes after the overlay was discarded"
    );
    assert_eq!(engine.reg_read(Register::RBX), 1);
}

#[test]
fn removing_execute_permission_still_faults_at_an_address_already_executed() {
    // `check_executable` runs on what would otherwise be a cache hit. If a hit
    // skipped it, a page the host has just made non-executable would go on
    // executing — which is a security hole invented by an optimisation.
    let mut engine = engine_with(&INC_RAX, Permission::ALL);

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);

    engine
        .memory
        .protect(CODE, 0x1000, Permission::READ | Permission::WRITE)
        .expect("drop EXEC on the code page");

    match engine.emu_start(CODE, 0, 0, 1) {
        Err(EmulatorError::PermissionDenied { address, kind, .. }) => {
            assert_eq!(address, CODE);
            assert_eq!(kind, AccessKind::Fetch);
        }
        other => panic!("expected a fetch permission fault, got {other:?}"),
    }
    assert_eq!(
        engine.reg_read(Register::RAX),
        1,
        "the instruction executed from a non-executable page"
    );
}

#[test]
fn unmapping_and_remapping_an_executed_address_faults_and_then_runs_the_new_bytes() {
    let mut engine = engine_with(&INC_RAX, Permission::ALL);

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);

    engine
        .memory
        .unmap(CODE, 0x1000)
        .expect("unmap the code page");

    match engine.emu_start(CODE, 0, 0, 1) {
        Err(EmulatorError::UnmappedMemory { address, kind, .. }) => {
            assert_eq!(address, CODE);
            assert_eq!(kind, AccessKind::Fetch);
        }
        other => panic!("expected an unmapped fetch fault, got {other:?}"),
    }

    // A fresh page at the same address with different bytes in it. The slot is
    // still occupied by the entry the first run left there.
    engine
        .memory
        .map(CODE, 0x1000, Permission::ALL)
        .expect("map the page again");
    engine
        .memory
        .write_code(CODE, &INC_RBX)
        .expect("seed the new page");

    run(&mut engine, CODE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 1);
    assert_eq!(engine.reg_read(Register::RBX), 1);
}

/// `mov rax, 0x11223344` — seven bytes, so at [`STRADDLE`] its last three lie
/// on the next page. The immediate's high byte is at `CODE_TAIL + 2`.
const MOV_RAX_IMM32: [u8; 7] = [0x48, 0xC7, 0xC0, 0x44, 0x33, 0x22, 0x11];

#[test]
fn patching_the_continuation_page_of_a_straddling_instruction_changes_what_executes() {
    // The bytes that changed are on the *second* page, which is reached only by
    // the decode loop's second iteration. A cache answered from the first chunk
    // would never see them.
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE, 0x2000, Permission::ALL)
        .expect("map both pages");
    engine
        .memory
        .write_code(STRADDLE, &MOV_RAX_IMM32)
        .expect("seed the straddling instruction");

    run(&mut engine, STRADDLE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 0x1122_3344);

    engine
        .memory
        .write(CODE_TAIL + 2, &[0x7F])
        .expect("patch the immediate's high byte, which is on the second page");

    run(&mut engine, STRADDLE, 1);
    assert_eq!(
        engine.reg_read(Register::RAX),
        0x7F22_3344,
        "the second run used the immediate from the first run's decode"
    );
}

#[test]
fn unmapping_the_continuation_page_still_faults_after_a_successful_straddle() {
    // The straddle equivalent of the permission test above: the first page is
    // untouched and perfectly executable, and the fault has to come from the
    // page the instruction runs off into. `mem_fault_test.rs` has twenty
    // straddle cases; what this one adds is that the address was executed
    // successfully first, so the cache has an entry for it.
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE, 0x2000, Permission::ALL)
        .expect("map both pages");
    engine
        .memory
        .write_code(STRADDLE, &MOV_RAX_IMM32)
        .expect("seed the straddling instruction");

    run(&mut engine, STRADDLE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 0x1122_3344);

    engine
        .memory
        .unmap(CODE_TAIL, 0x1000)
        .expect("unmap the continuation page");

    match engine.emu_start(STRADDLE, 0, 0, 1) {
        Err(EmulatorError::UnmappedMemory { address, kind, .. }) => {
            assert_eq!(
                address, CODE_TAIL,
                "the fault names the continuation page, not the one RIP is on"
            );
            assert_eq!(kind, AccessKind::Fetch);
        }
        other => panic!("expected an unmapped fetch fault, got {other:?}"),
    }
}

#[test]
fn making_the_continuation_page_non_executable_still_faults_after_a_straddle() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE, 0x2000, Permission::ALL)
        .expect("map both pages");
    engine
        .memory
        .write_code(STRADDLE, &MOV_RAX_IMM32)
        .expect("seed the straddling instruction");

    run(&mut engine, STRADDLE, 1);
    assert_eq!(engine.reg_read(Register::RAX), 0x1122_3344);

    engine
        .memory
        .protect(CODE_TAIL, 0x1000, Permission::READ | Permission::WRITE)
        .expect("drop EXEC on the continuation page only");

    match engine.emu_start(STRADDLE, 0, 0, 1) {
        Err(EmulatorError::PermissionDenied { address, kind, .. }) => {
            assert_eq!(address, CODE_TAIL);
            assert_eq!(kind, AccessKind::Fetch);
        }
        other => panic!("expected a fetch permission fault, got {other:?}"),
    }
}

#[test]
fn a_cloned_engine_runs_the_bytes_its_own_memory_has() {
    // Cloning an engine gives the clone an empty cache, which is only safe
    // because the cache is derived state. Prove the derivation: two engines
    // whose memories now disagree about one address must disagree about what
    // executes there.
    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(CODE, 0x2000, Permission::ALL).expect("map a base");
    base.write_code(CODE, &INC_RAX).expect("seed the base");

    let mut original = Engine::new_memory(EngineMode::Mode64, CowMemory::new(Rc::new(base)));
    original
        .emu_start(CODE, 0, 0, 1)
        .expect("the original executes");
    assert_eq!(original.reg_read(Register::RAX), 1);

    let mut forked = original.clone();
    forked
        .memory
        .write(CODE, &INC_RBX)
        .expect("the fork's overlay takes the write");

    forked.emu_start(CODE, 0, 0, 1).expect("the fork executes");
    assert_eq!(forked.reg_read(Register::RAX), 1);
    assert_eq!(forked.reg_read(Register::RBX), 1);

    // The original's bytes did not change, so neither does what it runs.
    original
        .emu_start(CODE, 0, 0, 1)
        .expect("the original executes again");
    assert_eq!(original.reg_read(Register::RAX), 2);
    assert_eq!(original.reg_read(Register::RBX), 0);
}

#[test]
fn a_thousand_addresses_rewritten_between_runs_all_take_effect() {
    // The tests above each turn on one address, which a cache with a broken tag
    // could pass by accident. This one fills the table: 1024 distinct addresses
    // executed, then every one of them rewritten, then all executed again.
    const COUNT: usize = 1024;

    let mut code = Vec::with_capacity(COUNT * INC_RAX.len());
    for _ in 0..COUNT {
        code.extend_from_slice(&INC_RAX);
    }
    let size = (code.len() + 0xFFF) & !0xFFF;

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE, size, Permission::ALL)
        .expect("map the code");
    engine
        .memory
        .write_code(CODE, &code)
        .expect("seed the code");

    run(&mut engine, CODE, COUNT);
    assert_eq!(engine.reg_read(Register::RAX), COUNT as u64);
    assert_eq!(engine.reg_read(Register::RBX), 0);

    let mut patched = Vec::with_capacity(code.len());
    for _ in 0..COUNT {
        patched.extend_from_slice(&INC_RBX);
    }
    engine
        .memory
        .write_code(CODE, &patched)
        .expect("rewrite every instruction");

    run(&mut engine, CODE, COUNT);
    assert_eq!(
        engine.reg_read(Register::RAX),
        COUNT as u64,
        "some of the second run came from the first run's decodes"
    );
    assert_eq!(engine.reg_read(Register::RBX), COUNT as u64);
}
