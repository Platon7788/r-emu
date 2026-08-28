//! Memory faults that describe themselves, and a hook that can repair one.
//!
//! `UnmappedMemory`/`PermissionDenied` used to carry nothing but an address, so
//! a consumer could not tell a failed load from a failed store from a failed
//! instruction fetch, nor how many bytes were wanted. Both now carry an
//! [`AccessKind`] and a size.
//!
//! The other half is repair. `on_mem_fault` already let a consumer map a page
//! on demand, but a `PermissionDenied` was unconditionally fatal: "the page is
//! there, it is just read-only, let me fix the protection and continue" was
//! impossible. `on_prot_fault` is that hook, kept separate from `on_mem_fault`
//! because mapping a page and re-protecting one are different repairs and a
//! consumer usually wants exactly one of them.
//!
//! Both repairs are retried **exactly once**. A hook that claims `Ok(true)`
//! without fixing anything must end the run with the retry's error — never spin
//! — and the two "lies about handling it" tests below are what hold that line:
//! a regression there hangs the suite instead of failing an assertion.

use remu64::hooks::HookManager;
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register,
    memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x7000;
/// Mapped, but readable only — the write-protection case.
const READ_ONLY: u64 = 0x8000;
/// Mapped `READ|WRITE`, deliberately without `EXEC` — the fetch-protection case.
const NO_EXEC: u64 = 0xA000;
/// Nothing is ever mapped here.
const UNMAPPED: u64 = 0x9_0000;

/// `mov eax, [rdi]` — a 4-byte data read from wherever RDI points.
const MOV_EAX_MEM_RDI: [u8; 2] = [0x8B, 0x07];
/// `mov [rdi], eax` — a 4-byte data write to wherever RDI points.
const MOV_MEM_RDI_EAX: [u8; 2] = [0x89, 0x07];
/// `mov rax, 7` — the "this code actually ran" marker.
const MOV_RAX_7: [u8; 7] = [0x48, 0xC7, 0xC0, 0x07, 0x00, 0x00, 0x00];

fn engine() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(READ_ONLY, 0x1000, Permission::READ)
        .unwrap();
    engine
        .memory
        .map(NO_EXEC, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, DATA + 0x800);
    engine
}

/// Put `bytes` at `CODE` and point the data operand at `target`.
fn arm(engine: &mut Engine<OwnedMemory>, bytes: &[u8], target: u64) {
    engine.memory.write(CODE, bytes).unwrap();
    engine.reg_write(Register::RDI, target);
}

#[track_caller]
fn expect_unmapped(
    result: remu64::Result<()>,
    kind: AccessKind,
    address: u64,
    size: usize,
    what: &str,
) {
    match result {
        Err(EmulatorError::UnmappedMemory {
            address: got_address,
            size: got_size,
            kind: got_kind,
        }) => assert_eq!(
            (got_kind, got_address, got_size),
            (kind, address, size),
            "{what}: wrong (kind, address, size) on the unmapped-memory error"
        ),
        other => panic!("{what}: expected an unmapped-memory error, got {other:?}"),
    }
}

#[track_caller]
fn expect_denied(
    result: remu64::Result<()>,
    kind: AccessKind,
    address: u64,
    size: usize,
    what: &str,
) {
    match result {
        Err(EmulatorError::PermissionDenied {
            address: got_address,
            size: got_size,
            kind: got_kind,
        }) => assert_eq!(
            (got_kind, got_address, got_size),
            (kind, address, size),
            "{what}: wrong (kind, address, size) on the permission-denied error"
        ),
        other => panic!("{what}: expected a permission-denied error, got {other:?}"),
    }
}

/// Records what the fault hooks were told and declines every repair.
#[derive(Default)]
struct FaultSpy {
    mem_faults: Vec<(AccessKind, u64, usize)>,
    prot_faults: Vec<(AccessKind, u64, usize)>,
}

impl HookManager<OwnedMemory> for FaultSpy {
    fn on_mem_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<bool> {
        self.mem_faults.push((kind, address, size));
        Ok(false)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<bool> {
        self.prot_faults.push((kind, address, size));
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// An unmapped access describes itself
// ---------------------------------------------------------------------------

#[test]
fn an_unmapped_read_reaches_the_fault_hook_as_a_sized_read() {
    let mut engine = engine();
    arm(&mut engine, &MOV_EAX_MEM_RDI, UNMAPPED);

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    assert_eq!(spy.mem_faults, vec![(AccessKind::Read, UNMAPPED, 4)]);
    assert!(spy.prot_faults.is_empty(), "nothing was mapped to protect");
    expect_unmapped(result, AccessKind::Read, UNMAPPED, 4, "unmapped read");
}

#[test]
fn an_unmapped_write_reaches_the_fault_hook_as_a_sized_write() {
    let mut engine = engine();
    arm(&mut engine, &MOV_MEM_RDI_EAX, UNMAPPED);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    assert_eq!(spy.mem_faults, vec![(AccessKind::Write, UNMAPPED, 4)]);
    assert!(spy.prot_faults.is_empty(), "nothing was mapped to protect");
    expect_unmapped(result, AccessKind::Write, UNMAPPED, 4, "unmapped write");
}

#[test]
fn an_unmapped_fetch_reaches_the_fault_hook_as_a_fetch() {
    let mut engine = engine();

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(UNMAPPED, 0, 0, 1, &mut spy);

    // Size 1: the executability check asks `permissions` about one address, so
    // all that is known at that point is that *some* instruction byte is wanted.
    assert_eq!(spy.mem_faults, vec![(AccessKind::Fetch, UNMAPPED, 1)]);
    assert!(spy.prot_faults.is_empty(), "nothing was mapped to protect");
    expect_unmapped(result, AccessKind::Fetch, UNMAPPED, 1, "unmapped fetch");
}

// ---------------------------------------------------------------------------
// A hook that maps the page makes the access succeed
// ---------------------------------------------------------------------------

/// Maps the faulting page and, for a fetch, fills it with [`MOV_RAX_7`].
#[derive(Default)]
struct Mapper {
    calls: usize,
}

impl HookManager<OwnedMemory> for Mapper {
    fn on_mem_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> remu64::Result<bool> {
        self.calls += 1;
        let page = address & !0xFFF;
        let perms = match kind {
            AccessKind::Fetch => Permission::ALL,
            _ => Permission::READ | Permission::WRITE,
        };
        e.memory.map(page, 0x1000, perms)?;
        match kind {
            AccessKind::Fetch => e.memory.write_code(page, &MOV_RAX_7)?,
            // A distinctive value so the read below cannot pass by accident.
            AccessKind::Read => e.memory.write(address, &0x1234_5678u32.to_le_bytes())?,
            AccessKind::Write => {}
        }
        Ok(true)
    }
}

#[test]
fn a_mapping_fault_hook_makes_an_unmapped_read_succeed() {
    let mut engine = engine();
    arm(&mut engine, &MOV_EAX_MEM_RDI, UNMAPPED);

    let mut mapper = Mapper::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut mapper)
        .expect("the mapped page should satisfy the retried read");

    assert_eq!(mapper.calls, 1, "the retry must not fault a second time");
    assert_eq!(engine.reg_read(Register::RAX), 0x1234_5678);
}

#[test]
fn a_mapping_fault_hook_makes_an_unmapped_write_succeed() {
    let mut engine = engine();
    arm(&mut engine, &MOV_MEM_RDI_EAX, UNMAPPED);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut mapper = Mapper::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut mapper)
        .expect("the mapped page should satisfy the retried write");

    assert_eq!(mapper.calls, 1, "the retry must not fault a second time");
    let mut got = [0u8; 4];
    engine.memory.read(UNMAPPED, &mut got).unwrap();
    assert_eq!(u32::from_le_bytes(got), 0xDEAD_BEEF);
}

#[test]
fn a_mapping_fault_hook_makes_an_unmapped_fetch_succeed() {
    let mut engine = engine();

    let mut mapper = Mapper::default();
    engine
        .emu_start_with_hooks(UNMAPPED, 0, 0, 1, &mut mapper)
        .expect("the mapped code page should satisfy the retried fetch");

    assert_eq!(mapper.calls, 1, "the retry must not fault a second time");
    assert_eq!(engine.reg_read(Register::RAX), 7);
}

// ---------------------------------------------------------------------------
// A mapped page with the wrong protection is a different hook
// ---------------------------------------------------------------------------

#[test]
fn a_write_to_a_read_only_page_reaches_the_protection_hook() {
    let mut engine = engine();
    arm(&mut engine, &MOV_MEM_RDI_EAX, READ_ONLY);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    assert_eq!(spy.prot_faults, vec![(AccessKind::Write, READ_ONLY, 4)]);
    assert!(
        spy.mem_faults.is_empty(),
        "the page is mapped, so the mapping hook must stay out of it"
    );
    expect_denied(result, AccessKind::Write, READ_ONLY, 4, "read-only write");
}

#[test]
fn executing_from_a_non_executable_page_reaches_the_protection_hook() {
    let mut engine = engine();
    engine.memory.write(NO_EXEC, &MOV_RAX_7).unwrap();

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(NO_EXEC, 0, 0, 1, &mut spy);

    assert_eq!(spy.prot_faults, vec![(AccessKind::Fetch, NO_EXEC, 1)]);
    assert!(
        spy.mem_faults.is_empty(),
        "the page is mapped, so the mapping hook must stay out of it"
    );
    expect_denied(
        result,
        AccessKind::Fetch,
        NO_EXEC,
        1,
        "non-executable fetch",
    );
}

/// Grants the faulting page whatever it was missing and says so.
#[derive(Default)]
struct Reprotector {
    calls: usize,
}

impl HookManager<OwnedMemory> for Reprotector {
    fn on_prot_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> remu64::Result<bool> {
        self.calls += 1;
        e.memory
            .protect(address & !0xFFF, 0x1000, Permission::ALL)?;
        Ok(true)
    }
}

#[test]
fn a_protection_hook_makes_a_write_to_a_read_only_page_succeed() {
    let mut engine = engine();
    arm(&mut engine, &MOV_MEM_RDI_EAX, READ_ONLY);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut hooks = Reprotector::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .expect("the re-protected page should satisfy the retried write");

    assert_eq!(hooks.calls, 1, "the retry must not fault a second time");
    let mut got = [0u8; 4];
    engine.memory.read(READ_ONLY, &mut got).unwrap();
    assert_eq!(u32::from_le_bytes(got), 0xDEAD_BEEF);
}

#[test]
fn a_protection_hook_makes_a_non_executable_page_runnable() {
    let mut engine = engine();
    engine.memory.write(NO_EXEC, &MOV_RAX_7).unwrap();

    let mut hooks = Reprotector::default();
    engine
        .emu_start_with_hooks(NO_EXEC, 0, 0, 1, &mut hooks)
        .expect("the re-protected page should satisfy the retried fetch");

    assert_eq!(hooks.calls, 1, "the retry must not fault a second time");
    assert_eq!(engine.reg_read(Register::RAX), 7);
}

// ---------------------------------------------------------------------------
// Retry discipline: one attempt, then the error
// ---------------------------------------------------------------------------

/// Claims every fault is handled and fixes nothing.
#[derive(Default)]
struct Liar {
    mem_calls: usize,
    prot_calls: usize,
}

impl HookManager<OwnedMemory> for Liar {
    fn on_mem_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _kind: AccessKind,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<bool> {
        self.mem_calls += 1;
        Ok(true)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _kind: AccessKind,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<bool> {
        self.prot_calls += 1;
        Ok(true)
    }
}

#[test]
fn a_mem_fault_hook_that_lies_about_handling_it_gets_an_error_not_a_loop() {
    let mut engine = engine();
    arm(&mut engine, &MOV_EAX_MEM_RDI, UNMAPPED);

    let mut liar = Liar::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut liar);

    // Reaching this line at all is most of the test: the engine retries once
    // and returns the retry's error rather than asking the hook again.
    assert_eq!(liar.mem_calls, 1, "the fault must be offered exactly once");
    expect_unmapped(
        result,
        AccessKind::Read,
        UNMAPPED,
        4,
        "lying mem-fault hook",
    );
}

#[test]
fn a_prot_fault_hook_that_lies_about_handling_it_gets_an_error_not_a_loop() {
    let mut engine = engine();
    arm(&mut engine, &MOV_MEM_RDI_EAX, READ_ONLY);

    let mut liar = Liar::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut liar);

    assert_eq!(liar.prot_calls, 1, "the fault must be offered exactly once");
    expect_denied(
        result,
        AccessKind::Write,
        READ_ONLY,
        4,
        "lying prot-fault hook",
    );
}

#[test]
fn a_lying_hook_cannot_loop_on_a_non_executable_page_either() {
    let mut engine = engine();
    engine.memory.write(NO_EXEC, &MOV_RAX_7).unwrap();

    let mut liar = Liar::default();
    let result = engine.emu_start_with_hooks(NO_EXEC, 0, 0, 1, &mut liar);

    assert_eq!(liar.prot_calls, 1, "the fault must be offered exactly once");
    expect_denied(result, AccessKind::Fetch, NO_EXEC, 1, "lying fetch repair");
}

// ---------------------------------------------------------------------------
// Nothing changes for a consumer with no hooks
// ---------------------------------------------------------------------------

#[test]
fn without_hooks_an_unmapped_access_still_propagates_now_with_kind_and_size() {
    {
        let mut e = engine();
        arm(&mut e, &MOV_EAX_MEM_RDI, UNMAPPED);
        expect_unmapped(
            e.emu_start(CODE, 0, 0, 1),
            AccessKind::Read,
            UNMAPPED,
            4,
            "default hooks, unmapped read",
        );
    }
    {
        let mut e = engine();
        arm(&mut e, &MOV_MEM_RDI_EAX, UNMAPPED);
        expect_unmapped(
            e.emu_start(CODE, 0, 0, 1),
            AccessKind::Write,
            UNMAPPED,
            4,
            "default hooks, unmapped write",
        );
    }
    {
        let mut e = engine();
        expect_unmapped(
            e.emu_start(UNMAPPED, 0, 0, 1),
            AccessKind::Fetch,
            UNMAPPED,
            1,
            "default hooks, unmapped fetch",
        );
    }
}

#[test]
fn without_hooks_a_permission_error_still_propagates_now_with_kind_and_size() {
    {
        let mut e = engine();
        arm(&mut e, &MOV_MEM_RDI_EAX, READ_ONLY);
        expect_denied(
            e.emu_start(CODE, 0, 0, 1),
            AccessKind::Write,
            READ_ONLY,
            4,
            "default hooks, read-only write",
        );
    }
    {
        let mut e = engine();
        e.memory.write(NO_EXEC, &MOV_RAX_7).unwrap();
        expect_denied(
            e.emu_start(NO_EXEC, 0, 0, 1),
            AccessKind::Fetch,
            NO_EXEC,
            1,
            "default hooks, non-executable fetch",
        );
    }
}
