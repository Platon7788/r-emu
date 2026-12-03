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
//! Both repairs are retried **exactly once**. A hook that claims
//! [`FaultOutcome::Handled`] without fixing anything must end the run with the
//! retry's error — never spin — and the two "lies about handling it" tests
//! below are what hold that line: a regression there hangs the suite instead of
//! failing an assertion.
//!
//! The third answer is [`FaultOutcome::Stop`]: decline, *and* end the run
//! cleanly with the fault's own error discarded. That is the outcome a
//! consumer takes when it has already recorded why it cannot repair the fault
//! and would rather hand its caller that record than an `Err`.

#[path = "common/materialize.rs"]
mod coupled_fixture;

use remu64::hooks::HookManager;
use remu64::{
    AccessKind, CowMemory, EmulatorError, Engine, EngineMode, FaultOutcome, OwnedMemory,
    Permission, Register,
    memory::{MemoryRegion, MemoryRegionMut, MemoryRegionRef, MemoryTrait},
};

const CODE: u64 = 0x1000;
/// Directly after [`CODE`], `READ|WRITE` but not `EXEC` — the page an
/// instruction laid across the boundary runs off into.
const CODE_TAIL: u64 = 0x2000;
/// The last four bytes of [`CODE`]: an instruction placed here straddles into
/// [`CODE_TAIL`], which is what makes the decode loop fetch twice.
const STRADDLE: u64 = CODE_TAIL - 4;
const DATA: u64 = 0x7000;
/// Mapped, but readable only — the write-protection case.
const READ_ONLY: u64 = 0x8000;
/// Mapped `READ|WRITE`, deliberately without `EXEC` — the fetch-protection case.
const NO_EXEC: u64 = 0xA000;
/// Mapped `EXEC` but not `READ`: executable code the engine cannot *fetch*.
/// The executability check passes it and `fetch_with_hooks` is what faults.
const EXEC_ONLY: u64 = 0xB000;
/// Mapped `WRITE` but not `READ` — the read-protection case.
const WRITE_ONLY: u64 = 0xC000;
/// Directly after [`READ_ONLY`], so a read running off the end of that page
/// lands in nothing at all.
const PAST_READ_ONLY: u64 = READ_ONLY + 0x1000;
/// Nothing is ever mapped here.
const UNMAPPED: u64 = 0x9_0000;

/// `mov eax, [rdi]` — a 4-byte data read from wherever RDI points.
const MOV_EAX_MEM_RDI: [u8; 2] = [0x8B, 0x07];
/// `mov [rdi], eax` — a 4-byte data write to wherever RDI points.
const MOV_MEM_RDI_EAX: [u8; 2] = [0x89, 0x07];
/// `mov [rdi], rax` — an 8-byte data write, wide enough to straddle a page.
const MOV_MEM_RDI_RAX: [u8; 3] = [0x48, 0x89, 0x07];
/// `mov rax, 7` — the "this code actually ran" marker. Seven bytes, so placing
/// it at [`STRADDLE`] puts three of them on the next page.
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
    engine
        .memory
        .map(CODE_TAIL, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(EXEC_ONLY, 0x1000, Permission::EXEC)
        .unwrap();
    engine
        .memory
        .map(WRITE_ONLY, 0x1000, Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, DATA + 0x800);
    engine
}

/// Lay [`MOV_RAX_7`] across the [`CODE`]/[`CODE_TAIL`] boundary.
fn arm_straddling(engine: &mut Engine<OwnedMemory>) {
    engine.memory.write(STRADDLE, &MOV_RAX_7).unwrap();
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
    ) -> remu64::Result<FaultOutcome> {
        self.mem_faults.push((kind, address, size));
        Ok(FaultOutcome::Declined)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.prot_faults.push((kind, address, size));
        Ok(FaultOutcome::Declined)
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
    ) -> remu64::Result<FaultOutcome> {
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
        Ok(FaultOutcome::Handled)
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
    ) -> remu64::Result<FaultOutcome> {
        self.calls += 1;
        e.memory
            .protect(address & !0xFFF, 0x1000, Permission::ALL)?;
        Ok(FaultOutcome::Handled)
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
    ) -> remu64::Result<FaultOutcome> {
        self.mem_calls += 1;
        Ok(FaultOutcome::Handled)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _kind: AccessKind,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.prot_calls += 1;
        Ok(FaultOutcome::Handled)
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

// ---------------------------------------------------------------------------
// The hook is told the byte that faulted, not the base of the access
// ---------------------------------------------------------------------------

#[test]
fn a_write_straddling_into_a_read_only_page_reports_the_page_that_needs_fixing() {
    let mut engine = engine();
    // The last four bytes of DATA plus the first four of READ_ONLY.
    arm(&mut engine, &MOV_MEM_RDI_RAX, READ_ONLY - 4);
    engine.reg_write(Register::RAX, 0x1122_3344_5566_7788);

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    // Not `(Write, READ_ONLY - 4, 8)`: that address sits in a page that is
    // already perfectly writable, and a page-granular hook told *that* would
    // re-protect the wrong page and fault again on the retry.
    assert_eq!(spy.prot_faults, vec![(AccessKind::Write, READ_ONLY, 4)]);
    expect_denied(
        result,
        AccessKind::Write,
        READ_ONLY,
        4,
        "straddling write into a read-only page",
    );
}

#[test]
fn a_page_granular_hook_can_repair_a_straddling_write() {
    let mut engine = engine();
    arm(&mut engine, &MOV_MEM_RDI_RAX, READ_ONLY - 4);
    engine.reg_write(Register::RAX, 0x1122_3344_5566_7788);

    // The idiomatic repair: re-protect the page the reported address lands in.
    let mut hooks = Reprotector::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .expect("re-protecting the reported page must satisfy the retried write");

    assert_eq!(hooks.calls, 1, "the retry must not fault a second time");
    let mut got = [0u8; 8];
    engine.memory.read(READ_ONLY - 4, &mut got).unwrap();
    assert_eq!(u64::from_le_bytes(got), 0x1122_3344_5566_7788);
}

#[test]
fn a_read_running_off_the_end_of_a_page_reports_the_unmapped_remainder() {
    let mut engine = engine();
    // Two bytes inside READ_ONLY, two bytes past its end.
    arm(&mut engine, &MOV_EAX_MEM_RDI, PAST_READ_ONLY - 2);

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    // Two bytes were already satisfied, so two are still wanted from the
    // faulting address — not four from the access base.
    assert_eq!(spy.mem_faults, vec![(AccessKind::Read, PAST_READ_ONLY, 2)]);
    expect_unmapped(
        result,
        AccessKind::Read,
        PAST_READ_ONLY,
        2,
        "read off the end of a page",
    );
}

/// The permission-denied half of the test above.
///
/// `MemoryTrait::read` reports `size: buf.len() - offset` in two arms seven
/// lines apart — one for `UnmappedMemory`, one for `PermissionDenied` — and
/// only the first had a test. A mutation run found the second: `- offset`
/// could become `+ offset` and nothing failed.
///
/// `tests/memory_model_test.rs` does not reach it either. Its `CowMemory` arm
/// cannot: that backing hands its base a clipped chunk and then `restate_fault`
/// *recomputes* the size from the access, discarding whatever the base
/// reported. Its `OwnedMemory` arm starts from an empty memory, so producing
/// two adjacent regions with different permissions and then reading across
/// their boundary takes a specific three-operation sequence its cases did not
/// generate.
///
/// `NO_EXEC` is `READ|WRITE` and `EXEC_ONLY` is the page directly above it,
/// mapped `EXEC` with no `READ`. A four-byte read starting two bytes below the
/// boundary is therefore half satisfied and then denied.
#[test]
fn a_read_running_into_an_unreadable_page_reports_the_denied_remainder() {
    let mut engine = engine();
    arm(&mut engine, &MOV_EAX_MEM_RDI, EXEC_ONLY - 2);

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    // Two bytes were already satisfied, so two are still wanted from the
    // faulting address — not four from the access base.
    assert_eq!(spy.prot_faults, vec![(AccessKind::Read, EXEC_ONLY, 2)]);
    expect_denied(
        result,
        AccessKind::Read,
        EXEC_ONLY,
        2,
        "read running into an unreadable page",
    );
}

/// `write_code` sizes its fault the same way every other access does.
///
/// It bypasses the permission checks, so `UnmappedMemory` is the only fault it
/// can raise — and that arm carried the same untested `- offset` as the read
/// above. Driven directly rather than through the engine, because nothing in
/// the guest reaches `write_code`: it is the API a *host* uses to seed memory.
#[test]
fn write_code_running_off_the_end_of_a_page_reports_the_unmapped_remainder() {
    let mut engine = engine();

    // Two bytes inside READ_ONLY, two bytes past its end into nothing.
    let err = engine
        .memory
        .write_code(PAST_READ_ONLY - 2, &[0xAA; 4])
        .expect_err("the last two bytes have nowhere to go");

    match err {
        EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        } => assert_eq!(
            (kind, address, size),
            (AccessKind::Write, PAST_READ_ONLY, 2),
            "two bytes were already written, so two are still wanted from the faulting address"
        ),
        other => panic!("expected an unmapped-memory error, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The decode loop's executability check: a straddling instruction
// ---------------------------------------------------------------------------

#[test]
fn an_instruction_straddling_into_a_non_executable_page_reaches_the_protection_hook() {
    let mut engine = engine();
    arm_straddling(&mut engine);

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(STRADDLE, 0, 0, 1, &mut spy);

    // The first page passed `step`'s check; this fault is the decode loop's,
    // raised for the continuation page after the second fetch.
    assert_eq!(spy.prot_faults, vec![(AccessKind::Fetch, CODE_TAIL, 1)]);
    expect_denied(
        result,
        AccessKind::Fetch,
        CODE_TAIL,
        1,
        "straddling fetch into a non-executable page",
    );
}

#[test]
fn a_protection_hook_can_repair_the_continuation_page_of_a_straddling_instruction() {
    let mut engine = engine();
    arm_straddling(&mut engine);

    let mut hooks = Reprotector::default();
    engine
        .emu_start_with_hooks(STRADDLE, 0, 0, 1, &mut hooks)
        .expect("re-protecting the continuation page must let the instruction decode");

    assert_eq!(hooks.calls, 1, "the retry must not fault a second time");
    assert_eq!(engine.reg_read(Register::RAX), 7);
}

/// Repairs the continuation page and then asks to stop, mid-decode.
#[derive(Default)]
struct RepairThenStop {
    calls: usize,
}

impl HookManager<OwnedMemory> for RepairThenStop {
    fn on_prot_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.calls += 1;
        e.memory
            .protect(address & !0xFFF, 0x1000, Permission::ALL)?;
        e.emu_stop();
        Ok(FaultOutcome::Handled)
    }
}

#[test]
fn a_stop_from_the_decode_loops_protection_hook_keeps_the_instruction_from_running() {
    let mut engine = engine();
    arm_straddling(&mut engine);

    let mut hooks = RepairThenStop::default();
    engine
        .emu_start_with_hooks(STRADDLE, 0, 0, 1, &mut hooks)
        .expect("a stop is not a failure");

    assert_eq!(hooks.calls, 1);
    // Fetching has no guest-visible effect, so the instruction must not have
    // run and RIP must still point at it — the contract for any hook that runs
    // before decoding finishes.
    assert_eq!(
        engine.reg_read(Register::RAX),
        0,
        "the instruction must not have run"
    );
    assert_eq!(engine.reg_read(Register::RIP), STRADDLE);
}

/// Records the fault, repairs nothing, and answers with a fixed outcome.
///
/// With [`FaultOutcome::Stop`] this is the shape a real consumer reaches for —
/// rdex's `ZeroPageFiller` refusing a page that overlaps captured dump bytes is
/// exactly it: "I cannot fix this; halt cleanly so my caller can read what I
/// recorded."
struct RefuseWith {
    outcome: FaultOutcome,
    /// Recorded, not just counted: the engine raises each outcome from its own
    /// match arm, and the `(kind, address, size)` triple is what says *which*
    /// arm a test actually reached. Two tests can both see one `on_prot_fault`
    /// call and still be exercising different code.
    mem_faults: Vec<(AccessKind, u64, usize)>,
    prot_faults: Vec<(AccessKind, u64, usize)>,
}

impl RefuseWith {
    fn new(outcome: FaultOutcome) -> Self {
        Self {
            outcome,
            mem_faults: Vec::new(),
            prot_faults: Vec::new(),
        }
    }
}

impl HookManager<OwnedMemory> for RefuseWith {
    fn on_mem_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.mem_faults.push((kind, address, size));
        Ok(self.outcome)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.prot_faults.push((kind, address, size));
        Ok(self.outcome)
    }
}

/// A *declining* fault hook can now end the run cleanly, by saying so.
///
/// This is what the whole three-way outcome exists for. Every other stop test
/// in this suite repairs-and-claims-handled, and before `FaultOutcome` the five
/// hooks that answer a fault had no way to express "I cannot repair this — halt
/// cleanly so my caller can read what I recorded": an `emu_stop()` alongside a
/// decline was overridden by the fault's own error, because a bare `false`
/// could not tell the engine whether losing that error was intended.
///
/// `Stop` says it is. The error is discarded, the run ends `Ok(())`, and
/// nothing else about the decline changes — which is the property the sibling
/// test below pins.
#[test]
fn a_fault_hook_answering_stop_ends_the_run_cleanly_and_discards_the_error() {
    let mut engine = engine();
    engine.memory.write_code(CODE, &MOV_EAX_MEM_RDI).unwrap();
    engine.reg_write(Register::RDI, UNMAPPED);

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(CODE, 0, 0, 2, &mut hooks)
        .expect("a stop from a declining fault hook is not an error");

    assert_eq!(
        hooks.mem_faults,
        vec![(AccessKind::Read, UNMAPPED, 4)],
        "stopping must not be retried"
    );
    // The flag is what tells "the hooks stopped it" from "it reached `until`",
    // so `Stop` has to set it exactly as `emu_stop()` would.
    assert!(engine.stop_requested());
    // The faulting instruction did not complete: the read never produced a
    // value, so EAX is untouched. RIP is past it because `step` advances RIP
    // before executing — a fault ends an instruction wherever it got to.
    assert_eq!(engine.reg_read(Register::RAX), 0);
    assert_eq!(
        engine.reg_read(Register::RIP),
        CODE + MOV_EAX_MEM_RDI.len() as u64
    );
}

/// `Declined` still propagates the original error, untouched.
///
/// The counterweight to the test above: adding a third outcome must not have
/// turned decline into anything softer. Same hook, same fault, one different
/// answer — and the error, its kind, its address and its size all still arrive.
#[test]
fn a_fault_hook_answering_declined_still_propagates_the_original_error() {
    let mut engine = engine();
    engine.memory.write_code(CODE, &MOV_EAX_MEM_RDI).unwrap();
    engine.reg_write(Register::RDI, UNMAPPED);

    let mut hooks = RefuseWith::new(FaultOutcome::Declined);
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 2, &mut hooks);

    assert_eq!(
        hooks.mem_faults,
        vec![(AccessKind::Read, UNMAPPED, 4)],
        "declining must not be retried"
    );
    expect_unmapped(result, AccessKind::Read, UNMAPPED, 4, "a declined fault");
    assert!(
        !engine.stop_requested(),
        "declining alone must not look like a requested halt"
    );
}

/// `emu_stop()` *and* decline is still the old, error-wins behaviour — and now
/// that is a choice rather than the only option.
///
/// Worth pinning separately: the flag cannot make the engine drop an error, so
/// a hook that wants the run to end `Ok(())` has to return `Stop`. A consumer
/// that reaches for `emu_stop()` here gets exactly what it always got.
#[derive(Default)]
struct StopFlagThenDecline {
    calls: usize,
}

impl HookManager<OwnedMemory> for StopFlagThenDecline {
    fn on_mem_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _kind: AccessKind,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.calls += 1;
        e.emu_stop();
        Ok(FaultOutcome::Declined)
    }
}

#[test]
fn emu_stop_alongside_a_decline_still_loses_to_the_faults_own_error() {
    let mut engine = engine();
    engine.memory.write_code(CODE, &MOV_EAX_MEM_RDI).unwrap();
    engine.reg_write(Register::RDI, UNMAPPED);

    let mut hooks = StopFlagThenDecline::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 2, &mut hooks);

    assert_eq!(hooks.calls, 1);
    expect_unmapped(
        result,
        AccessKind::Read,
        UNMAPPED,
        4,
        "a declined fault whose hook also set the stop flag",
    );
    assert!(
        engine.stop_requested(),
        "the flag is set, it just did not win"
    );
}

/// `Stop` from `on_prot_fault`, on a data access — the other fault hook, and
/// the write path rather than the read path.
#[test]
fn a_protection_hook_answering_stop_ends_the_run_cleanly() {
    let mut engine = engine();
    arm(&mut engine, &MOV_MEM_RDI_EAX, READ_ONLY);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(CODE, 0, 0, 2, &mut hooks)
        .expect("a stop from a declining protection hook is not an error");

    assert_eq!(hooks.prot_faults, vec![(AccessKind::Write, READ_ONLY, 4)]);
    assert!(engine.stop_requested());
    // The write never landed: the page is still what it was.
    let mut got = [0xFFu8; 4];
    engine.memory.read(READ_ONLY, &mut got).unwrap();
    assert_eq!(u32::from_le_bytes(got), 0);
}

/// `Stop` from a *fetch* fault, which runs before the instruction is decoded.
///
/// The pre-execution case: nothing ran, so RIP must still point at the
/// instruction that did not run — the same place every other pre-decode stop
/// leaves it.
#[test]
fn a_fetch_fault_answering_stop_leaves_rip_on_the_instruction_that_did_not_run() {
    let mut engine = engine();

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(UNMAPPED, 0, 0, 2, &mut hooks)
        .expect("a stop from a declining fetch fault is not an error");

    // Size 1 and kind Fetch: `check_executable` asks memory about a single
    // address, so this is its arm and not `fetch_with_hooks`' 16-byte one.
    assert_eq!(hooks.mem_faults, vec![(AccessKind::Fetch, UNMAPPED, 1)]);
    assert!(engine.stop_requested());
    assert_eq!(engine.reg_read(Register::RIP), UNMAPPED);
}

/// `Stop` from the executability check's *protection* hook — the second of the
/// two hooks that a single fetch can reach, and the only fall-through path in
/// the engine.
#[test]
fn a_non_executable_page_whose_protection_hook_stops_ends_the_run_cleanly() {
    let mut engine = engine();
    engine.memory.write(NO_EXEC, &MOV_RAX_7).unwrap();

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(NO_EXEC, 0, 0, 2, &mut hooks)
        .expect("a stop from the executability check is not an error");

    assert_eq!(hooks.prot_faults, vec![(AccessKind::Fetch, NO_EXEC, 1)]);
    assert!(
        hooks.mem_faults.is_empty(),
        "the page is mapped; only the EXEC bit is wrong"
    );
    assert!(engine.stop_requested());
    assert_eq!(engine.reg_read(Register::RAX), 0, "nothing ran");
    assert_eq!(engine.reg_read(Register::RIP), NO_EXEC);
}

/// `Stop` from `on_prot_fault` on a **data read** — `mem_read_with_hooks`'
/// protection arm, the sibling of the write arm above.
///
/// Each of the engine's eight `Stop` arms is its own two-line match arm, so a
/// copy-paste slip in one of them turns a requested clean halt back into the
/// old error while every other test still passes. The four tests here are what
/// make that impossible; the mirror of each is an existing `Declined`-form test
/// against the same fixture.
#[test]
fn a_read_of_an_unreadable_page_whose_protection_hook_stops_ends_the_run_cleanly() {
    let mut engine = engine();
    arm(&mut engine, &MOV_EAX_MEM_RDI, WRITE_ONLY);

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(CODE, 0, 0, 2, &mut hooks)
        .expect("a stop from a declining protection hook is not an error");

    assert_eq!(hooks.prot_faults, vec![(AccessKind::Read, WRITE_ONLY, 4)]);
    assert!(
        hooks.mem_faults.is_empty(),
        "the page is mapped, so the mapping hook must stay out of it"
    );
    assert!(engine.stop_requested());
    // The load never produced a value.
    assert_eq!(engine.reg_read(Register::RAX), 0);
    assert_eq!(
        engine.reg_read(Register::RIP),
        CODE + MOV_EAX_MEM_RDI.len() as u64
    );
}

/// `Stop` from `on_mem_fault` on a **data write** — `mem_write_with_hooks`'
/// mapping arm. Mirrors the read-side test above [`UNMAPPED`] covers.
#[test]
fn an_unmapped_write_whose_mapping_hook_stops_ends_the_run_cleanly() {
    let mut engine = engine();
    arm(&mut engine, &MOV_MEM_RDI_EAX, PAST_READ_ONLY);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(CODE, 0, 0, 2, &mut hooks)
        .expect("a stop from a declining mapping hook is not an error");

    assert_eq!(
        hooks.mem_faults,
        vec![(AccessKind::Write, PAST_READ_ONLY, 4)]
    );
    assert!(hooks.prot_faults.is_empty());
    assert!(engine.stop_requested());
    // The store never landed, and nothing was mapped for it to land in.
    assert!(!engine.memory.is_mapped(PAST_READ_ONLY));
}

/// `Stop` from `on_prot_fault` on a **fetch** — `fetch_with_hooks`' protection
/// arm, which only [`EXEC_ONLY`] reaches: the executability check demands only
/// `EXEC`, which that page has, so it passes and the *read* of the code bytes
/// is what faults.
#[test]
fn a_fetch_of_an_unreadable_code_page_whose_protection_hook_stops_ends_the_run_cleanly() {
    let mut engine = engine();
    engine.memory.write_code(EXEC_ONLY, &MOV_RAX_7).unwrap();

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(EXEC_ONLY, 0, 0, 2, &mut hooks)
        .expect("a stop from a declining fetch-protection hook is not an error");

    // Size 16 is the decoder's lookahead window, which is what distinguishes
    // this arm from `check_executable`'s single-address probe.
    assert_eq!(hooks.prot_faults, vec![(AccessKind::Fetch, EXEC_ONLY, 16)]);
    assert!(
        hooks.mem_faults.is_empty(),
        "the page is mapped; only its readability is wrong"
    );
    assert!(engine.stop_requested());
    // Nothing decoded, so nothing ran and RIP is still on the instruction.
    assert_eq!(engine.reg_read(Register::RAX), 0);
    assert_eq!(engine.reg_read(Register::RIP), EXEC_ONLY);
}

/// `Stop` from `on_mem_fault` on a **fetch** — `fetch_with_hooks`' mapping arm,
/// the last of the eight.
///
/// Reaching it needs a fetch that gets *past* the executability check and then
/// finds nothing to read, which only a straddling instruction produces: the
/// first page is mapped and executable, the decoder wants more bytes, and the
/// continuation page is not there. Starting a run at an unmapped address
/// instead lands on `check_executable`'s mapping arm, which is a different one.
#[test]
fn a_fetch_running_off_an_executable_page_whose_mapping_hook_stops_ends_the_run_cleanly() {
    /// The page directly before [`UNMAPPED`], mapped here and nowhere else, so
    /// running off its end lands in memory that is guaranteed absent.
    const RUNWAY: u64 = UNMAPPED - 0x1000;
    let straddle = UNMAPPED - 2;

    let mut engine = engine();
    engine.memory.map(RUNWAY, 0x1000, Permission::ALL).unwrap();
    // Only the two bytes that fit on the page: the third byte of
    // `mov rax, [rdi]` would live at `UNMAPPED`, which is exactly the memory
    // the second fetch has to go looking for.
    engine.memory.write_code(straddle, &[0x48, 0x8B]).unwrap();

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(straddle, 0, 0, 2, &mut hooks)
        .expect("a stop from a declining fetch-mapping hook is not an error");

    // The continuation page, asked for in full: 16 bytes, not the single-byte
    // probe `check_executable` would have reported.
    assert_eq!(hooks.mem_faults, vec![(AccessKind::Fetch, UNMAPPED, 16)]);
    assert!(hooks.prot_faults.is_empty());
    assert!(engine.stop_requested());
    // The instruction never finished decoding, so nothing ran.
    assert_eq!(engine.reg_read(Register::RAX), 0);
    assert_eq!(engine.reg_read(Register::RIP), straddle);
}

/// `Stop` from the decode loop's protection hook, on the continuation page of a
/// straddling instruction. The mirror of
/// [`a_stop_from_the_decode_loops_protection_hook_keeps_the_instruction_from_running`],
/// which repairs and claims `Handled` first.
#[test]
fn a_stop_from_the_decode_loops_protection_hook_also_ends_the_run_cleanly() {
    let mut engine = engine();
    arm_straddling(&mut engine);

    let mut hooks = RefuseWith::new(FaultOutcome::Stop);
    engine
        .emu_start_with_hooks(STRADDLE, 0, 0, 2, &mut hooks)
        .expect("a stop mid-decode is not an error");

    assert_eq!(hooks.prot_faults, vec![(AccessKind::Fetch, CODE_TAIL, 1)]);
    assert!(engine.stop_requested());
    assert_eq!(
        engine.reg_read(Register::RAX),
        0,
        "the instruction must not have run"
    );
    assert_eq!(engine.reg_read(Register::RIP), STRADDLE);
}

// ---------------------------------------------------------------------------
// The remaining `on_prot_fault` call sites
// ---------------------------------------------------------------------------

#[test]
fn fetching_from_an_unreadable_code_page_reaches_the_protection_hook() {
    let mut engine = engine();
    engine.memory.write_code(EXEC_ONLY, &MOV_RAX_7).unwrap();

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(EXEC_ONLY, 0, 0, 1, &mut spy);

    // `check_executable` only demands EXEC, which this page has, so it passes
    // and the fetch itself is what faults. The size is the decoder's 16-byte
    // lookahead window, not an instruction length.
    assert_eq!(spy.prot_faults, vec![(AccessKind::Fetch, EXEC_ONLY, 16)]);
    expect_denied(
        result,
        AccessKind::Fetch,
        EXEC_ONLY,
        16,
        "fetch from an unreadable code page",
    );
}

#[test]
fn a_protection_hook_makes_an_unreadable_code_page_fetchable() {
    let mut engine = engine();
    engine.memory.write_code(EXEC_ONLY, &MOV_RAX_7).unwrap();

    let mut hooks = Reprotector::default();
    engine
        .emu_start_with_hooks(EXEC_ONLY, 0, 0, 1, &mut hooks)
        .expect("the re-protected page should satisfy the retried fetch");

    // Unlike the executability check, this retry is a real re-read — granting
    // EXEC alone would not have been enough.
    assert_eq!(hooks.calls, 1, "the retry must not fault a second time");
    assert_eq!(engine.reg_read(Register::RAX), 7);
}

#[test]
fn a_read_of_an_unreadable_page_reaches_the_protection_hook() {
    let mut engine = engine();
    engine
        .memory
        .write(WRITE_ONLY, &0x1234_5678u32.to_le_bytes())
        .unwrap();
    arm(&mut engine, &MOV_EAX_MEM_RDI, WRITE_ONLY);

    let mut spy = FaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    assert_eq!(spy.prot_faults, vec![(AccessKind::Read, WRITE_ONLY, 4)]);
    assert!(
        spy.mem_faults.is_empty(),
        "the page is mapped, so the mapping hook must stay out of it"
    );
    expect_denied(
        result,
        AccessKind::Read,
        WRITE_ONLY,
        4,
        "read of an unreadable page",
    );
}

#[test]
fn a_protection_hook_makes_an_unreadable_page_readable() {
    let mut engine = engine();
    engine
        .memory
        .write(WRITE_ONLY, &0x1234_5678u32.to_le_bytes())
        .unwrap();
    arm(&mut engine, &MOV_EAX_MEM_RDI, WRITE_ONLY);

    let mut hooks = Reprotector::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .expect("the re-protected page should satisfy the retried read");

    assert_eq!(hooks.calls, 1, "the retry must not fault a second time");
    assert_eq!(engine.reg_read(Register::RAX), 0x1234_5678);
}

// ---------------------------------------------------------------------------
// The one path where a single access legitimately reaches both hooks
// ---------------------------------------------------------------------------

/// Maps the faulting code page without `EXEC`, then grants it on the second
/// hook — the executability check's fall-through, exercised end to end.
#[derive(Default)]
struct MapThenGrantExec {
    mapped: usize,
    granted: usize,
}

impl HookManager<OwnedMemory> for MapThenGrantExec {
    fn on_mem_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        assert_eq!(kind, AccessKind::Fetch);
        self.mapped += 1;
        let page = address & !0xFFF;
        e.memory
            .map(page, 0x1000, Permission::READ | Permission::WRITE)?;
        e.memory.write_code(page, &MOV_RAX_7)?;
        Ok(FaultOutcome::Handled)
    }

    fn on_prot_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        assert_eq!(kind, AccessKind::Fetch);
        self.granted += 1;
        e.memory
            .protect(address & !0xFFF, 0x1000, Permission::ALL)?;
        Ok(FaultOutcome::Handled)
    }
}

#[test]
fn a_page_that_is_mapped_but_left_non_executable_falls_through_to_the_second_hook() {
    let mut engine = engine();

    let mut hooks = MapThenGrantExec::default();
    engine
        .emu_start_with_hooks(UNMAPPED, 0, 0, 1, &mut hooks)
        .expect("both repairs together should let the code run");

    // The executability check is the only path where one access reaches both
    // hooks: mapping a page and making it executable are two repairs, and this
    // page needed both. One attempt each, no loop.
    assert_eq!((hooks.mapped, hooks.granted), (1, 1));
    assert_eq!(engine.reg_read(Register::RAX), 7);
}

// ---------------------------------------------------------------------------
// A composite backing must not describe its own internals to a fault hook
// ---------------------------------------------------------------------------

/// `CowMemory` faults a page into its overlay before writing, and that page
/// copy is a page-sized *read* of the page base. Left alone it surfaces as the
/// caller's error — the minidump path in `rdex` writes straight through a
/// `CowMemory` — and every one of the three fields would be a lie.
#[test]
fn a_cow_write_to_unmapped_memory_reports_the_write_not_the_page_copy() {
    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(CODE, 0x1000, Permission::ALL).unwrap();
    let mut mem = CowMemory::new(base);

    match mem.write(UNMAPPED + 4, &[0u8; 4]) {
        Err(EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        }) => assert_eq!(
            (kind, address, size),
            (AccessKind::Write, UNMAPPED + 4, 4),
            "not the page base, not a page's worth of bytes, and not a read"
        ),
        other => panic!("expected an unmapped-memory error, got {other:?}"),
    }
}

/// The mirror problem: `CowMemory::read` hands the base one *chunk* at a time,
/// so the base's error counts the bytes remaining in that chunk rather than in
/// the access the caller made.
#[test]
fn a_cow_read_reports_the_bytes_the_caller_still_wanted_not_the_chunks() {
    const GAP: u64 = CODE + 0x1000;
    const FAR: u64 = GAP + 0x1000;

    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(CODE, 0x1000, Permission::READ).unwrap();
    base.map(FAR, 0x1000, Permission::ALL).unwrap();
    let mut mem = CowMemory::new(base);

    // Touch FAR so it exists in the overlay: that is what makes the read below
    // stop its base chunk early, at FAR rather than at the end of the access.
    mem.write(FAR, &[1u8]).unwrap();

    // Sixteen bytes of CODE, then the unmapped GAP page, then into FAR.
    let start = GAP - 0x10;
    let mut buf = vec![0u8; (FAR + 0x10 - start) as usize];
    match mem.read(start, &mut buf) {
        Err(EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        }) => assert_eq!(
            (kind, address, size),
            (AccessKind::Read, GAP, (FAR + 0x10 - GAP) as usize),
            "the size must count to the end of the access, not the end of the chunk"
        ),
        other => panic!("expected an unmapped-memory error, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// "Nothing here" and "here, but not readable" are different faults
// ---------------------------------------------------------------------------
//
// `CowMemory` used to settle both questions with the same read probe, so a base
// page mapped without `READ` looked exactly like no page at all. Two things
// followed, and they chained: a guest write to such a page raised
// `UnmappedMemory` and so reached `on_mem_fault`, and the repair that hook's
// documentation recommends — `engine.memory.map(page, ..)` — was *accepted*,
// because `map`'s base-overlap check used the same probe. The result was a
// fresh zeroed overlay shadowing a live base region at permissions of the
// hook's choosing: data and permission corruption reached by following the
// documentation.

type Cow = CowMemory<OwnedMemory>;

/// Bytes written into [`WRITE_ONLY`] while it was still readable. Nothing may
/// read them afterwards — they are here so that a page silently replaced by a
/// zeroed overlay is distinguishable from the real one.
const BASE_MARKER: u8 = 0xA5;

/// A second recognisable byte, for the *tail* region of a base whose page holds
/// two of them. Distinct from [`BASE_MARKER`] so a copy that stopped at the
/// boundary between the two regions is visible as the wrong byte rather than as
/// a coincidentally right one.
const TAIL_MARKER: u8 = 0x5A;

/// A `CowMemory` whose base holds [`CODE`] and [`DATA`] normally, and
/// [`WRITE_ONLY`] mapped `WRITE` without `READ` — present, but not readable.
fn cow_engine() -> Engine<Cow> {
    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(CODE, 0x1000, Permission::ALL).unwrap();
    base.map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    base.map(WRITE_ONLY, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    base.write(WRITE_ONLY, &[BASE_MARKER; 4]).unwrap();
    base.protect(WRITE_ONLY, 0x1000, Permission::WRITE).unwrap();

    let mut engine = Engine::new_memory(EngineMode::Mode64, CowMemory::new(base));
    engine.reg_write(Register::RSP, DATA + 0x800);
    engine
}

/// [`arm`], for the copy-on-write engine.
fn arm_cow(engine: &mut Engine<Cow>, bytes: &[u8], target: u64) {
    engine.memory.write(CODE, bytes).unwrap();
    engine.reg_write(Register::RDI, target);
}

/// [`FaultSpy`], for the copy-on-write engine.
#[derive(Default)]
struct CowFaultSpy {
    mem_faults: Vec<(AccessKind, u64, usize)>,
    prot_faults: Vec<(AccessKind, u64, usize)>,
}

impl HookManager<Cow> for CowFaultSpy {
    fn on_mem_fault(
        &mut self,
        _e: &mut Engine<Cow>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.mem_faults.push((kind, address, size));
        Ok(FaultOutcome::Declined)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<Cow>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.prot_faults.push((kind, address, size));
        Ok(FaultOutcome::Declined)
    }
}

/// Performs the repair [`HookManager::on_mem_fault`] documents — map the
/// faulting page — and counts both hooks, so a test can say which one ran.
#[derive(Default)]
struct CowMapper {
    mapped: usize,
    prot_faults: usize,
}

impl HookManager<Cow> for CowMapper {
    fn on_mem_fault(
        &mut self,
        e: &mut Engine<Cow>,
        _kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.mapped += 1;
        e.memory.map(
            address & !0xFFF,
            0x1000,
            Permission::READ | Permission::WRITE,
        )?;
        Ok(FaultOutcome::Handled)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<Cow>,
        _kind: AccessKind,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.prot_faults += 1;
        Ok(FaultOutcome::Declined)
    }
}

#[test]
fn a_cow_write_to_a_mapped_but_unreadable_base_page_is_a_protection_fault() {
    let mut engine = cow_engine();
    arm_cow(&mut engine, &MOV_MEM_RDI_EAX, WRITE_ONLY);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut spy = CowFaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    assert_eq!(
        spy.mem_faults,
        vec![],
        "the base page is mapped, so nothing here is a mapping fault"
    );
    assert_eq!(
        spy.prot_faults,
        vec![(AccessKind::Write, WRITE_ONLY, 4)],
        "the page copy cannot read the base page: that is a protection fault, \
         and it must still describe the guest's four-byte write"
    );
    expect_denied(
        result,
        AccessKind::Write,
        WRITE_ONLY,
        4,
        "cow write to a mapped, unreadable base page",
    );
}

#[test]
fn a_cow_map_refuses_to_shadow_a_mapped_but_unreadable_base_page() {
    let mut engine = cow_engine();

    match engine
        .memory
        .map(WRITE_ONLY, 0x1000, Permission::READ | Permission::WRITE)
    {
        Err(EmulatorError::InvalidArgument(message)) => assert!(
            message.contains("overlap with base"),
            "the refusal must name the base overlap, got {message:?}"
        ),
        other => panic!("mapping over a live base region must be refused, got {other:?}"),
    }

    // Nothing was shadowed: the page still has exactly the base's permissions,
    // and it still refuses to be read. A zeroed overlay at `READ|WRITE` would
    // answer both differently — and would have buried `BASE_MARKER`.
    assert_eq!(
        engine.memory.permissions(WRITE_ONLY).unwrap().bits(),
        Permission::WRITE.bits(),
        "the base region's permissions must survive the refused map"
    );
    expect_denied(
        engine.memory.read(WRITE_ONLY, &mut [0u8; 4]),
        AccessKind::Read,
        WRITE_ONLY,
        4,
        "reading the still-unreadable base page",
    );
}

#[test]
fn a_cow_write_to_a_genuinely_unmapped_page_is_still_a_mapping_fault() {
    let mut engine = cow_engine();
    arm_cow(&mut engine, &MOV_MEM_RDI_EAX, UNMAPPED);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut spy = CowFaultSpy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);

    assert_eq!(
        spy.prot_faults,
        vec![],
        "nothing is mapped there, so there is no protection to fix"
    );
    assert_eq!(spy.mem_faults, vec![(AccessKind::Write, UNMAPPED, 4)]);
    expect_unmapped(
        result,
        AccessKind::Write,
        UNMAPPED,
        4,
        "cow write to an unmapped page",
    );
}

#[test]
fn a_cow_mapping_hook_still_repairs_a_genuinely_unmapped_page() {
    let mut engine = cow_engine();
    arm_cow(&mut engine, &MOV_MEM_RDI_EAX, UNMAPPED);
    engine.reg_write(Register::RAX, 0xDEAD_BEEF);

    let mut hooks = CowMapper::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .expect("the mapped page should satisfy the retried write");

    assert_eq!((hooks.mapped, hooks.prot_faults), (1, 0));
    let mut got = [0u8; 4];
    engine.memory.read(UNMAPPED, &mut got).unwrap();
    assert_eq!(u32::from_le_bytes(got), 0xDEAD_BEEF);
}

/// The end of the [`RaggedBase`] region, three quarters of the way into a page.
const RAGGED_END: u64 = DATA + 0xC00;

/// A base whose one region ends mid-page — the shape a minidump memory
/// descriptor has, and the only way to reach `copy_page`'s partial-extent path,
/// since [`OwnedMemory::map`] insists on a page-aligned size.
struct RaggedBase {
    region: MemoryRegion,
}

impl RaggedBase {
    fn new() -> Self {
        let mut region = MemoryRegion::new(
            DATA,
            (RAGGED_END - DATA) as usize,
            Permission::READ | Permission::WRITE,
        );
        let len = region.data.len();
        region.data[len - 4..].copy_from_slice(&[BASE_MARKER; 4]);
        Self { region }
    }
}

impl MemoryTrait for RaggedBase {
    fn materialize_run(
        &self,
        address: u64,
        data: &mut [u8],
    ) -> remu64::Result<remu64::MaterializedRun> {
        coupled_fixture::stable_fixture_run(self, &[&self.region], address, data)
    }

    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        if self.region.contains(addr) {
            Some(self.region.as_ref())
        } else {
            None
        }
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        if self.region.contains(addr) {
            Some(self.region.as_mut())
        } else {
            None
        }
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.find_region(addr)
            .map(|r| r.permissions)
            .ok_or(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            })
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }
}

/// The extent of a partially-backed page is measured by what the base *has*,
/// and the copy has to carry every one of those bytes. The old probe loop
/// measured readability instead; the two agree here, which is exactly why this
/// guards the rewrite.
#[test]
fn a_cow_page_copy_carries_a_base_region_that_ends_mid_page() {
    let mut mem: CowMemory<RaggedBase> = CowMemory::new(RaggedBase::new());

    // Fault the page in by writing to the front of it.
    mem.write(DATA, &[1u8; 4]).unwrap();

    let mut got = [0u8; 4];
    mem.read(RAGGED_END - 4, &mut got).unwrap();
    assert_eq!(
        got, [BASE_MARKER; 4],
        "the copy must reach the end of the base region, not stop short of it"
    );

    expect_unmapped(
        mem.read(RAGGED_END, &mut [0u8; 4]),
        AccessKind::Read,
        RAGGED_END,
        4,
        "past the end of the base region",
    );
}

// ---------------------------------------------------------------------------
// An overlay region answers to its permissions like any other region
// ---------------------------------------------------------------------------
//
// `CowMemory::read`'s overlay branch used to copy straight out of
// `overlay_region.data` with no `READ` check — unlike the default
// `MemoryTrait::read`, and unlike `CowMemory::write`'s own `WRITE` check right
// beside it. Since `protect` edits only the overlay, taking `READ` away from a
// faulted-in page left it fully readable: a silent permission bypass on the
// exact boundary a caller had just gone out of its way to draw.

/// The scenario in full: fault a page in, take `READ` away, and try to read it.
#[test]
fn a_read_of_an_overlay_page_that_lost_read_is_denied() {
    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut mem: Cow = CowMemory::new(base);

    // Faults DATA into the overlay at the base's READ|WRITE.
    mem.write(DATA, &[BASE_MARKER; 4]).unwrap();

    // Sanity: while the overlay page still has READ, it reads back.
    let mut got = [0u8; 4];
    mem.read(DATA, &mut got).unwrap();
    assert_eq!(got, [BASE_MARKER; 4]);

    // Now take READ away. `protect` acts on the overlay, which is where the
    // page now lives, so this really does change the page being read.
    mem.protect(DATA, 0x1000, Permission::WRITE).unwrap();

    expect_denied(
        mem.read(DATA, &mut [0u8; 4]),
        AccessKind::Read,
        DATA,
        4,
        "an overlay page stripped of READ must not hand its bytes back",
    );
}

/// The fault names the first byte it could not satisfy and the bytes still
/// wanted from there — not the access base and its full length — so a hook can
/// repair the page the error actually names.
#[test]
fn a_read_running_into_an_unreadable_overlay_page_reports_from_that_page() {
    const SECOND: u64 = DATA + 0x1000;

    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(DATA, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut mem: Cow = CowMemory::new(base);

    // Fault both pages in, then strip READ from the second only.
    mem.write(DATA, &[1u8]).unwrap();
    mem.write(SECOND, &[1u8]).unwrap();
    mem.protect(SECOND, 0x1000, Permission::WRITE).unwrap();

    // Eight bytes starting four before the boundary: the first four are
    // readable, the last four are not.
    expect_denied(
        mem.read(SECOND - 4, &mut [0u8; 8]),
        AccessKind::Read,
        SECOND,
        4,
        "the first unreadable byte and the bytes still wanted from it",
    );
}

/// Restoring `READ` restores the real bytes — the check gates the read, it does
/// not discard the page.
#[test]
fn restoring_read_on_an_overlay_page_makes_it_readable_again() {
    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut mem: Cow = CowMemory::new(base);

    mem.write(DATA, &[BASE_MARKER; 4]).unwrap();
    mem.protect(DATA, 0x1000, Permission::WRITE).unwrap();
    expect_denied(
        mem.read(DATA, &mut [0u8; 4]),
        AccessKind::Read,
        DATA,
        4,
        "denied while READ is absent",
    );

    mem.protect(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    let mut got = [0u8; 4];
    mem.read(DATA, &mut got).unwrap();
    assert_eq!(
        got, [BASE_MARKER; 4],
        "the CoW-modified bytes must survive the round trip through protect"
    );
}

/// The no-regression side of the same check: an overlay page that never lost
/// `READ` is untouched by it, including one whose permissions are narrower than
/// the base's in some *other* bit.
#[test]
fn an_overlay_page_that_kept_read_is_unaffected() {
    let mut base: OwnedMemory = OwnedMemory::new();
    base.map(DATA, 0x1000, Permission::ALL).unwrap();
    let mut mem: Cow = CowMemory::new(base);

    mem.write(DATA, &[BASE_MARKER; 4]).unwrap();

    // Drop WRITE and EXEC but keep READ.
    mem.protect(DATA, 0x1000, Permission::READ).unwrap();

    let mut got = [0u8; 4];
    mem.read(DATA, &mut got).unwrap();
    assert_eq!(got, [BASE_MARKER; 4], "READ is present; the read stands");

    // And the write check still bites, as it always did.
    expect_denied(
        mem.write(DATA, &[0u8; 4]),
        AccessKind::Write,
        DATA,
        4,
        "dropping WRITE must still deny a write",
    );
}

// ---------------------------------------------------------------------------
// A single page holding a readable prefix and an unreadable tail
// ---------------------------------------------------------------------------

/// Where [`SplitPermBase`]'s readable first region ends — halfway into the page
/// at [`DATA`], so both of its regions live inside one page.
const SPLIT_MID: u64 = DATA + 0x800;

/// A base with two regions of *different permissions inside a single page*:
/// `[DATA, SPLIT_MID)` readable, `[SPLIT_MID, DATA + 0x1000)` mapped `WRITE`
/// only. Neither [`OwnedMemory`] nor [`RaggedBase`] can produce this —
/// `OwnedMemory::map` is page-granular, and `RaggedBase` has one region that
/// simply ends — yet it is the shape that separates the two ways of measuring
/// how much of a page a base has.
///
/// `copy_page` measures the extent by presence ([`MemoryTrait::is_mapped`]), so
/// it sees the whole page, insists on all of it, and surfaces the base's honest
/// `PermissionDenied`. The probe it replaced measured *readability*, so it
/// stopped at [`SPLIT_MID`], copied the prefix, and reported success — silently
/// dropping a mapped half-page and giving the overlay the prefix's permissions.
/// [`RaggedBase`] cannot catch that: with nothing at all past its end, the two
/// measurements agree.
struct SplitPermBase {
    readable: MemoryRegion,
    unreadable: MemoryRegion,
}

impl SplitPermBase {
    fn new() -> Self {
        Self::with_tail(Permission::WRITE, DATA + 0x1000)
    }

    /// The same two-regions-in-one-page shape, with the second region's
    /// permissions and end chosen by the caller.
    ///
    /// An `end` short of the page is what reaches `copy_page`'s measurement at
    /// all: a page the base holds in full is copied by the single whole-page
    /// read on the fast path, whatever its regions look like, so a seam alone
    /// is not enough to exercise the slow arm.
    fn with_tail(tail: Permission, end: u64) -> Self {
        let mut readable = MemoryRegion::new(
            DATA,
            (SPLIT_MID - DATA) as usize,
            Permission::READ | Permission::WRITE,
        );
        let len = readable.data.len();
        readable.data[len - 4..].copy_from_slice(&[BASE_MARKER; 4]);

        let mut unreadable = MemoryRegion::new(SPLIT_MID, (end - SPLIT_MID) as usize, tail);
        let len = unreadable.data.len();
        unreadable.data[len - 4..].copy_from_slice(&[TAIL_MARKER; 4]);

        Self {
            readable,
            unreadable,
        }
    }

    fn region_at(&self, addr: u64) -> Option<&MemoryRegion> {
        [&self.readable, &self.unreadable]
            .into_iter()
            .find(|r| r.contains(addr))
    }
}

impl MemoryTrait for SplitPermBase {
    fn materialize_run(
        &self,
        address: u64,
        data: &mut [u8],
    ) -> remu64::Result<remu64::MaterializedRun> {
        coupled_fixture::stable_fixture_run(
            self,
            &[&self.readable, &self.unreadable],
            address,
            data,
        )
    }

    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.region_at(addr).map(|r| r.as_ref())
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        if self.readable.contains(addr) {
            Some(self.readable.as_mut())
        } else if self.unreadable.contains(addr) {
            Some(self.unreadable.as_mut())
        } else {
            None
        }
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.region_at(addr)
            .map(|r| r.permissions)
            .ok_or(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            })
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("read-only base".into()))
    }
}

/// Two adjacent readable regions inside one page are one continuous mapping,
/// and the measurement has to walk straight through the seam between them.
///
/// This is the case that separates *how far does the base's mapping run* from
/// *how far does the region under the first byte run*. The two are the same
/// number for [`RaggedBase`] and for every page-granular base; here they differ
/// by a quarter page, because the base holds `[DATA, SPLIT_MID)` and
/// `[SPLIT_MID, DATA + 0xC00)` as two regions and nothing above.
///
/// Getting there needs both halves of that shape. The page must be **short**,
/// or the whole-page read on the fast path succeeds and the measurement never
/// runs; and the second region must be **readable**, or the copy is refused
/// (the test below this one) and the measurement's answer never matters.
///
/// The consequence of stopping at the seam is not a bad read — an address the
/// overlay does not cover falls through to the base, which has those bytes and
/// hands back the right ones. It is a **write that fails on memory the base
/// has**: `find_region_mut` searches the overlay only, so a truncated copy
/// makes `[SPLIT_MID, DATA + 0xC00)` unwritable through this view and reports
/// it as unmapped.
#[test]
fn a_cow_page_copy_walks_through_the_seam_between_two_adjacent_base_regions() {
    /// One quarter-page short of the page end, so the fast path cannot take it.
    const SHORT_END: u64 = DATA + 0xC00;

    let mut mem: CowMemory<SplitPermBase> = CowMemory::new(SplitPermBase::with_tail(
        Permission::READ | Permission::WRITE,
        SHORT_END,
    ));

    // Fault the page in by writing to the front of it.
    mem.write(DATA, &[1u8; 4]).unwrap();

    let mut got = [0u8; 4];
    mem.read(SPLIT_MID - 4, &mut got).unwrap();
    assert_eq!(
        got, [BASE_MARKER; 4],
        "the first region's own bytes must survive the copy"
    );

    let overwrite = [!TAIL_MARKER; 4];
    mem.write(SHORT_END - 4, &overwrite).expect(
        "the second region is mapped, readable and adjacent to the first, so the page copy \
         must have carried it into the overlay; a measurement that stopped at the seam leaves \
         these bytes outside the overlay and this write fails as unmapped",
    );

    let mut got = [0u8; 4];
    mem.read(SHORT_END - 4, &mut got).unwrap();
    assert_eq!(got, overwrite, "the write must be visible through the view");

    // And it was a copy-on-write, not a write through to the base.
    mem.reset_to_base();
    let mut got = [0u8; 4];
    mem.read(SHORT_END - 4, &mut got).unwrap();
    assert_eq!(
        got, [TAIL_MARKER; 4],
        "throwing the overlay away must take the modification with it"
    );
}

/// A page whose tail the base holds but will not read cannot be copied, and the
/// attempt must say so rather than quietly copying the readable prefix.
///
/// Against the readability probe this replaced, the write below *succeeds*: the
/// probe stops at [`SPLIT_MID`], the prefix is copied, and half a mapped page
/// vanishes from the overlay's view of the world.
#[test]
fn a_cow_page_copy_refuses_a_page_whose_tail_is_mapped_but_unreadable() {
    let mut mem: CowMemory<SplitPermBase> = CowMemory::new(SplitPermBase::new());

    // The write targets the *readable* half, so nothing about the access
    // itself is at fault — it is the page copy underneath that cannot be made.
    // The fault is restated against the caller's access: the page copy's own
    // address lies outside it, so the error names the access base and the
    // bytes still wanted from there.
    expect_denied(
        mem.write(DATA, &[1u8; 4]),
        AccessKind::Write,
        DATA,
        4,
        "a page with an unreadable tail must not be copied in on the sly",
    );

    // Nothing was copied, so no partial overlay now shadows the base: the
    // readable half still reads through to the real bytes.
    let mut got = [0u8; 4];
    mem.read(SPLIT_MID - 4, &mut got).unwrap();
    assert_eq!(
        got, [BASE_MARKER; 4],
        "the failed copy must leave the base reachable, not a truncated overlay"
    );

    // And the unreadable half is still reported as a protection fault, not as
    // absent — it is mapped, the base just will not read it.
    expect_denied(
        mem.read(SPLIT_MID, &mut [0u8; 4]),
        AccessKind::Read,
        SPLIT_MID,
        4,
        "the mapped-but-unreadable tail",
    );
}

// ---------------------------------------------------------------------------
// A guest store that cannot finish does not start (wave 6 task H2-R, F1)
//
// `MemoryTrait::write` used to walk region by region and keep whatever fit
// before the fault, so an eight-byte store four bytes below the end of a
// mapping left those four bytes changed and then reported the fault. The
// authority that this is wrong is the host, not the manual: the differential
// oracle's `rep_state_at_a_fault` runs a `rep movsw` whose element straddles a
// `PAGE_NOACCESS` boundary and the hardware leaves **both** halves of that
// element untouched. These are the same rule asked of one plain `mov`, in the
// file that owns what a fault says about itself, so it keeps holding on a host
// the oracle skips.
// ---------------------------------------------------------------------------

/// A mapped page whose successor is not mapped at all. Away from every other
/// constant in this file so that nothing else can be repaired into it.
const LONE: u64 = 0x5_0000;

#[test]
fn a_store_that_runs_off_the_end_of_a_mapping_commits_none_of_itself() {
    let mut engine = engine();
    engine
        .memory
        .map(LONE, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    // Nothing at LONE + 0x1000.
    let seeded = [0xECu8; 8];
    engine.memory.write(LONE + 0x1000 - 8, &seeded).unwrap();

    arm(&mut engine, &MOV_MEM_RDI_RAX, LONE + 0x1000 - 4);
    engine.reg_write(Register::RAX, 0xA5A5_A5A5_A5A5_A5A5);

    expect_unmapped(
        engine.emu_start(CODE, 0, 0, 1),
        AccessKind::Write,
        LONE + 0x1000,
        4,
        "an eight-byte store four bytes below the end of the mapping",
    );

    let mut got = [0u8; 8];
    engine.memory.read(LONE + 0x1000 - 8, &mut got).unwrap();
    assert_eq!(
        got, seeded,
        "the half of the store that had somewhere to go must not have gone there: the hardware commits neither half"
    );
}

#[test]
fn a_store_that_runs_into_a_read_only_page_commits_none_of_itself() {
    let mut engine = engine();
    let seeded = [0xECu8; 8];
    engine.memory.write(DATA + 0x1000 - 8, &seeded).unwrap();

    // DATA's successor is READ_ONLY, so the second half of this store is
    // refused for a different reason than the test above and must be refused
    // just as completely.
    arm(&mut engine, &MOV_MEM_RDI_RAX, DATA + 0x1000 - 4);
    engine.reg_write(Register::RAX, 0xA5A5_A5A5_A5A5_A5A5);

    expect_denied(
        engine.emu_start(CODE, 0, 0, 1),
        AccessKind::Write,
        READ_ONLY,
        4,
        "an eight-byte store four bytes below a page whose successor is read-only",
    );

    let mut got = [0u8; 8];
    engine.memory.read(DATA + 0x1000 - 8, &mut got).unwrap();
    assert_eq!(
        got, seeded,
        "a store refused on permissions commits nothing either"
    );
}

#[test]
fn a_repaired_straddling_store_lands_whole() {
    let mut engine = engine();
    engine
        .memory
        .map(LONE, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    arm(&mut engine, &MOV_MEM_RDI_RAX, LONE + 0x1000 - 4);
    engine.reg_write(Register::RAX, 0xA5A5_A5A5_A5A5_A5A5);

    let mut mapper = Mapper::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut mapper)
        .expect("mapping the page the store ran into must let the retry finish it");

    assert_eq!(mapper.calls, 1, "the retry must not fault a second time");
    let mut got = [0u8; 8];
    engine.memory.read(LONE + 0x1000 - 4, &mut got).unwrap();
    assert_eq!(
        got, [0xA5u8; 8],
        "the retry writes the whole store, both halves, exactly once"
    );
}

/// A write of no bytes succeeds anywhere, including where nothing is mapped.
///
/// The walk that `MemoryTrait::write` replaced answered this by accident — its
/// loop condition was `offset < data.len()` and never ran — and the
/// all-or-nothing path answers it on purpose, because that path looks up the
/// region before it looks at the length. Worth a test rather than a comment:
/// an empty write is what a zero-length `rep movsb` repair or a generic
/// buffer copy can produce, and turning it into an `UnmappedMemory` would be a
/// refusal no caller asked for.
///
/// `CowMemory::write` is a **separate body** and had to be asked separately
/// (re-review finding M-7). Its answer is protected by a different expression
/// — `data.len() > 1`, which gates the whole per-page pre-pass — and that is
/// exactly the expression to get wrong, since the pre-pass computes
/// `access_end - 1` and an empty write would underflow it.
#[test]
fn a_write_of_nothing_succeeds_even_where_nothing_is_mapped() {
    let mut engine = engine();
    engine
        .memory
        .write(UNMAPPED, &[])
        .expect("an empty write touches no page, so no page has to be there");
    engine
        .memory
        .write(DATA, &[])
        .expect("and the same where a page is there");
    assert!(
        !engine.memory.is_mapped(UNMAPPED),
        "and it maps nothing on the way"
    );

    let mut base = OwnedMemory::new();
    base.map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    let mut cow: CowMemory<OwnedMemory> = CowMemory::new(base);
    cow.write(UNMAPPED, &[])
        .expect("the overlay's own write body answers an empty write the same way");
    cow.write(DATA, &[])
        .expect("and the same where the base has a page");
    assert_eq!(
        cow.overlay_regions().count(),
        0,
        "an empty write copies no page out of the base either"
    );
    assert!(
        !cow.is_mapped(UNMAPPED),
        "and the overlay maps nothing on the way"
    );
}

/// A **refused** straddling store through a `CowMemory` still leaves the near
/// page in the overlay, and `overlay_regions()` says so rather than pretending
/// otherwise.
///
/// Re-review finding M-8. The per-page pre-pass calls `copy_page` before it
/// knows the far page will accept the store, so a store that is then refused
/// has already brought the near page across. This is not a regression — the
/// commit loop that preceded the pre-pass copied the same page before writing
/// it — and the doc on `overlay_regions()` now states the bound rather than
/// claiming the list is exactly what the guest modified. The test is here so
/// that the statement is a measurement: if the copy is ever made conditional,
/// this goes red and the doc has to be rewritten with it.
#[test]
fn a_refused_straddling_store_leaves_the_near_page_in_the_overlay() {
    let mut base = OwnedMemory::new();
    base.map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    base.write(DATA + 0x1000 - 8, &[0xECu8; 8]).unwrap();
    let mut cow: CowMemory<OwnedMemory> = CowMemory::new(base);
    assert_eq!(
        cow.overlay_regions().count(),
        0,
        "nothing has been copied out yet"
    );

    // Nothing is mapped at DATA + 0x1000, so the second half of this store has
    // nowhere to go and the whole store is refused.
    expect_unmapped(
        cow.write(DATA + 0x1000 - 4, &[0xA5u8; 8]),
        AccessKind::Write,
        DATA + 0x1000,
        4,
        "an eight-byte store four bytes below the end of the base's only page",
    );

    let mut got = [0u8; 8];
    cow.read(DATA + 0x1000 - 8, &mut got).unwrap();
    assert_eq!(
        got, [0xECu8; 8],
        "the refusal is still all-or-nothing: not one byte of the near page changed"
    );
    assert_eq!(
        cow.overlay_regions().count(),
        1,
        "and the near page is in the overlay anyway, holding the base's own bytes -- which is what overlay_regions() documents itself as an upper bound for"
    );
}

/// A base whose two lookups **disagree**: `find_region` knows about both of
/// its regions, `find_region_mut` only about the first.
///
/// Nothing in `MemoryTrait` used to require the two to agree, and four
/// implementors in this workspace deliberately make them differ — but all four
/// refuse *every* address through `find_region_mut`, so they are turned away
/// at `write`'s fast path before either walk runs. This one disagrees over
/// **part of an extent**, which is the shape re-review finding M-9 names: with
/// the check walk asking `find_region` and the commit walk asking
/// `find_region_mut`, the check passes and the commit then stops half way,
/// leaving exactly the partial write the all-or-nothing rule exists to
/// prevent.
///
/// It breaks the contract `find_region_mut`'s doc now states. That is the
/// point: the rule is enforced by the body rather than trusted to the
/// implementor, so even a backing that breaks it cannot commit half a store.
struct TwoFacedBase {
    near: MemoryRegion,
    far: MemoryRegion,
}

const SEAM: u64 = DATA + 0x800;

impl TwoFacedBase {
    fn new() -> Self {
        Self {
            near: MemoryRegion::new(DATA, 0x800, Permission::READ | Permission::WRITE),
            far: MemoryRegion::new(SEAM, 0x800, Permission::READ | Permission::WRITE),
        }
    }
}

impl MemoryTrait for TwoFacedBase {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        [&self.near, &self.far]
            .into_iter()
            .find(|r| r.contains(addr))
            .map(|r| r.as_ref())
    }

    /// The far region is invisible here, and only here.
    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        if self.near.contains(addr) {
            Some(self.near.as_mut())
        } else {
            None
        }
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        self.find_region(addr)
            .map(|r| r.permissions)
            .ok_or(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            })
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("fixed layout".into()))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("fixed layout".into()))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument("fixed layout".into()))
    }
}

#[test]
fn a_backing_whose_two_lookups_disagree_still_cannot_commit_half_a_store() {
    let mut base = TwoFacedBase::new();
    base.near.data[0x7FC..].copy_from_slice(&[0xECu8; 4]);

    // Four bytes in the near region, four in the far one. The fast path cannot
    // serve it (the near region ends four bytes in), so it goes to the two
    // walks -- which is where the two lookups have to be the same question.
    expect_unmapped(
        base.write(SEAM - 4, &[0xA5u8; 8]),
        AccessKind::Write,
        SEAM,
        4,
        "a store across the seam of a backing whose mutable lookup stops at it",
    );

    assert_eq!(
        &base.near.data[0x7FC..],
        &[0xECu8; 4],
        "the half the commit walk could have written must not have been written: the check has to ask the lookup the commit will use"
    );
}

/// A VMOVDQU store is one memory operand, not a pair of independent XMM stores.
#[test]
fn ymm_store_does_not_commit_a_prefix_on_a_page_fault() {
    #[derive(Default)]
    struct Writes(Vec<(u64, Vec<u8>)>);
    impl<M: MemoryTrait> HookManager<M> for Writes {
        fn on_mem_write(&mut self, _: &mut Engine<M>, at: u64, data: &[u8]) -> remu64::Result<()> {
            self.0.push((at, data.to_vec()));
            Ok(())
        }
    }

    fn check<M: MemoryTrait>(mut e: Engine<M>, near: usize, protected: bool) {
        let bytes: [u8; 32] = std::array::from_fn(|i| (i + 1) as u8);
        let site = READ_ONLY - near as u64;
        e.reg_write(Register::EDI, site);
        e.ymm_write(
            Register::YMM0,
            [
                u128::from_le_bytes(bytes[..16].try_into().unwrap()),
                u128::from_le_bytes(bytes[16..].try_into().unwrap()),
            ],
        );
        let mut writes = Writes::default();
        let result = e.emu_start_with_hooks(CODE, CODE + 4, 0, 1, &mut writes);
        let mut before = [0; 32];
        e.memory.read(READ_ONLY - 32, &mut before).unwrap();
        assert_eq!(
            before, [0xa5; 32],
            "partial YMM store: {near} writable bytes"
        );
        match result.unwrap_err() {
            EmulatorError::PermissionDenied {
                address,
                size,
                kind,
            } if protected => {
                assert_eq!(
                    (address, size, kind),
                    (READ_ONLY, 32 - near, AccessKind::Write)
                );
            }
            EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            } if !protected => {
                assert_eq!(
                    (address, size, kind),
                    (READ_ONLY, 32 - near, AccessKind::Write)
                );
            }
            other => panic!("wrong YMM store fault: {other:?}"),
        }
        assert_eq!(writes.0, [(site, bytes.to_vec())]);
        if protected {
            e.memory
                .protect(READ_ONLY, 0x1000, Permission::ALL)
                .unwrap();
        } else {
            e.memory.map(READ_ONLY, 0x1000, Permission::ALL).unwrap();
        }
        // Reissue the known store after repairing the page. Check both outside bytes too.
        writes.0.clear();
        e.emu_start_with_hooks(CODE, CODE + 4, 0, 1, &mut writes)
            .unwrap();
        let mut after = [0; 34];
        e.memory.read(site - 1, &mut after).unwrap();
        assert_eq!(
            (after[0], &after[1..33], after[33]),
            (0xa5, bytes.as_slice(), 0)
        );
        assert_eq!(writes.0, [(site, bytes.to_vec())]);
    }
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for near in [16, 1, 15, 17, 31] {
            for protected in [false, true] {
                let base = || {
                    let mut base = OwnedMemory::new();
                    base.map(CODE, 0x1000, Permission::ALL).unwrap();
                    base.write(CODE, &[0xc5, 0xfe, 0x7f, 0x07]).unwrap(); // vmovdqu [edi/rdi],ymm0
                    base.map(DATA, 0x1000, Permission::ALL).unwrap();
                    base.write(READ_ONLY - 32, &[0xa5; 32]).unwrap();
                    if protected {
                        base.map(READ_ONLY, 0x1000, Permission::READ).unwrap();
                    }
                    base
                };
                check(Engine::new_memory(mode, base()), near, protected);
                check(
                    Engine::new_memory(mode, CowMemory::new(base())),
                    near,
                    protected,
                );
                let mut metered = Engine::new_memory(mode, CowMemory::new(base()));
                metered.set_host_byte_limit(Some(4 * 4096)).unwrap();
                check(metered, near, protected);
            }
        }
    }
}

/// Repairing a fault retries the complete memory operand. In particular a
/// refilled low lane must not be combined with a high lane read after repair.
#[test]
fn repaired_ymm_read_reloads_the_complete_operand() {
    const NEW: [u8; 32] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
    const FAR: u64 = DATA + 0x1000;
    #[derive(Default)]
    struct ReadLog {
        start: u64,
        repair: bool,
        attempts: Vec<(u64, usize)>,
        faults: Vec<(bool, AccessKind, u64, usize)>,
        completed: Vec<(u64, Vec<u8>)>,
    }
    impl ReadLog {
        fn fault<M: MemoryTrait>(
            &mut self,
            e: &mut Engine<M>,
            prot: bool,
            kind: AccessKind,
            at: u64,
            n: usize,
        ) -> remu64::Result<FaultOutcome> {
            self.faults.push((prot, kind, at, n));
            if !self.repair {
                return Ok(FaultOutcome::Declined);
            }
            if prot {
                e.memory.protect(FAR, 0x1000, Permission::ALL)?;
            } else {
                e.memory.map(FAR, 0x1000, Permission::ALL)?;
            }
            e.memory.write(self.start, &NEW)?;
            Ok(FaultOutcome::Handled)
        }
    }
    impl<M: MemoryTrait> HookManager<M> for ReadLog {
        fn on_mem_read(&mut self, _: &mut Engine<M>, at: u64, n: usize) -> remu64::Result<()> {
            self.attempts.push((at, n));
            Ok(())
        }
        fn on_mem_post_read(
            &mut self,
            _: &mut Engine<M>,
            at: u64,
            data: &[u8],
        ) -> remu64::Result<()> {
            self.completed.push((at, data.to_vec()));
            Ok(())
        }
        fn on_mem_fault(
            &mut self,
            e: &mut Engine<M>,
            kind: AccessKind,
            at: u64,
            n: usize,
        ) -> remu64::Result<FaultOutcome> {
            self.fault(e, false, kind, at, n)
        }
        fn on_prot_fault(
            &mut self,
            e: &mut Engine<M>,
            kind: AccessKind,
            at: u64,
            n: usize,
        ) -> remu64::Result<FaultOutcome> {
            self.fault(e, true, kind, at, n)
        }
    }
    fn check<M: MemoryTrait>(mut e: Engine<M>, near: usize, prot: bool, repair: bool, xor: bool) {
        let start = FAR - near as u64;
        // Map the protected page on this backing (in the overlay for CoW).
        // A consumer cannot grant read access to an unreadable base-only page.
        if prot {
            e.memory.map(FAR, 0x1000, Permission::WRITE).unwrap();
        }
        let seed = [u128::MAX; 2];
        e.reg_write(Register::EDI, start);
        e.ymm_write(Register::YMM0, seed);
        let mut h = ReadLog {
            start,
            repair,
            ..Default::default()
        };
        let r = e.emu_start_with_hooks(CODE, CODE + 4, 0, 1, &mut h);
        if repair {
            r.unwrap();
            let mask = if xor { u128::MAX } else { 0 };
            assert_eq!(
                e.ymm_read(Register::YMM0),
                [
                    u128::from_le_bytes(NEW[..16].try_into().unwrap()) ^ mask,
                    u128::from_le_bytes(NEW[16..].try_into().unwrap()) ^ mask,
                ],
                "mixed pre/post-repair YMM value"
            );
            assert_eq!(h.completed, [(start, NEW.to_vec())]);
        } else {
            let (protected, at, n, k) = match r.unwrap_err() {
                EmulatorError::PermissionDenied {
                    address,
                    size,
                    kind,
                } => (true, address, size, kind),
                EmulatorError::UnmappedMemory {
                    address,
                    size,
                    kind,
                } => (false, address, size, kind),
                other => panic!("unexpected read fault: {other:?}"),
            };
            assert_eq!(
                (protected, at, n, k),
                (prot, FAR, 32 - near, AccessKind::Read)
            );
            assert_eq!(e.ymm_read(Register::YMM0), seed);
            assert!(h.completed.is_empty(), "declined read published bytes");
        }
        assert_eq!(h.faults, [(prot, AccessKind::Read, FAR, 32 - near)]);
        assert_eq!(h.attempts, [(start, 32)]);
    }
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for near in [16, 1, 15, 17, 31] {
            for prot in [false, true] {
                for repair in [true, false] {
                    for xor in [false, true] {
                        let base = || {
                            let mut m = OwnedMemory::new();
                            m.map(CODE, 0x1000, Permission::ALL).unwrap();
                            // vmovdqu ymm0,[edi/rdi] or vpxor ymm0,ymm0,[edi/rdi]
                            let op = if xor {
                                [0xc5, 0xfd, 0xef, 0x07]
                            } else {
                                [0xc5, 0xfe, 0x6f, 0x07]
                            };
                            m.write(CODE, &op).unwrap();
                            m.map(DATA, 0x1000, Permission::ALL).unwrap();
                            m.write(FAR - 32, &[0xa5; 32]).unwrap();
                            m
                        };
                        check(Engine::new_memory(mode, base()), near, prot, repair, xor);
                        check(
                            Engine::new_memory(mode, CowMemory::new(base())),
                            near,
                            prot,
                            repair,
                            xor,
                        );
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct RefreshFetch {
    deny_at_fetch: bool,
    remove_read_at_repair: bool,
    patch_at: u64,
    fetches: Vec<(u64, usize)>,
    repairs: Vec<(AccessKind, u64, usize)>,
}

impl HookManager<OwnedMemory> for RefreshFetch {
    fn on_fetch(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<()> {
        self.fetches.push((address, size));
        if self.deny_at_fetch {
            self.deny_at_fetch = false;
            e.memory
                .protect(address & !0xfff, 0x1000, Permission::READ)?;
        }
        Ok(())
    }

    fn on_prot_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.repairs.push((kind, address, size));
        e.memory.write_code(self.patch_at, &[42])?;
        let rights = if self.remove_read_at_repair {
            Permission::EXEC
        } else {
            Permission::READ | Permission::EXEC
        };
        e.memory.protect(address & !0xfff, 0x1000, rights)?;
        Ok(FaultOutcome::Handled)
    }
}

fn warmed_fetch(rip: u64) -> Engine<OwnedMemory> {
    let mut engine = engine();
    engine
        .memory
        .protect(CODE_TAIL, 0x1000, Permission::ALL)
        .unwrap();
    // mov eax, 7: valid with the same width in a 32- or 64-bit instruction stream.
    engine.memory.write_code(rip, &[0xb8, 7, 0, 0, 0]).unwrap();
    engine.emu_start(rip, 0, 0, 1).unwrap();
    assert_eq!(engine.reg_read(Register::RAX), 7);
    engine.reg_write(Register::RAX, 99);
    engine
}

#[test]
fn a_repaired_fetch_uses_new_bytes_in_the_first_chunk() {
    let mut engine = warmed_fetch(CODE);
    let mut hooks = RefreshFetch {
        deny_at_fetch: true,
        patch_at: CODE + 1,
        ..RefreshFetch::default()
    };
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .unwrap();
    assert_eq!(hooks.fetches, [(CODE, 16)]);
    assert_eq!(hooks.repairs, [(AccessKind::Fetch, CODE, 1)]);
    assert_eq!(engine.reg_read(Register::RAX), 42);
    assert_eq!(engine.reg_read(Register::RIP), CODE + 5);
}

#[test]
fn a_repaired_fetch_uses_new_bytes_on_the_continuation() {
    let rip = CODE_TAIL - 1;
    let mut engine = warmed_fetch(rip);
    engine
        .memory
        .protect(CODE_TAIL, 0x1000, Permission::READ)
        .unwrap();
    let mut hooks = RefreshFetch {
        patch_at: CODE_TAIL,
        ..RefreshFetch::default()
    };
    engine
        .emu_start_with_hooks(rip, 0, 0, 1, &mut hooks)
        .unwrap();
    assert_eq!(hooks.fetches, [(rip, 1), (CODE_TAIL, 16)]);
    assert_eq!(hooks.repairs, [(AccessKind::Fetch, CODE_TAIL, 1)]);
    assert_eq!(engine.reg_read(Register::RAX), 42);
    assert_eq!(engine.reg_read(Register::RIP), rip + 5);
}

#[test]
fn a_repaired_fetch_does_not_use_stale_bytes_when_read_is_revoked() {
    let rip = CODE_TAIL - 1;
    let mut engine = warmed_fetch(rip);
    engine
        .memory
        .protect(CODE_TAIL, 0x1000, Permission::READ)
        .unwrap();
    let before = engine.budget_spent().unwrap().instructions;
    let mut hooks = RefreshFetch {
        patch_at: CODE_TAIL,
        remove_read_at_repair: true,
        ..RefreshFetch::default()
    };
    let result = engine.emu_start_with_hooks(rip, 0, 0, 1, &mut hooks);
    assert_eq!(hooks.fetches, [(rip, 1), (CODE_TAIL, 16)]);
    assert_eq!(hooks.repairs, [(AccessKind::Fetch, CODE_TAIL, 1)]);
    expect_denied(
        result,
        AccessKind::Fetch,
        CODE_TAIL,
        16,
        "refresh after protection repair",
    );
    assert_eq!(engine.reg_read(Register::RAX), 99);
    assert_eq!(engine.reg_read(Register::RIP), rip);
    assert_eq!(engine.budget_spent().unwrap().instructions, before);
}

// ---------------------------------------------------------------------------
// Masked stores are one store each.
//
// VMASKMOV, VPMASKMOV and [V]MASKMOVDQU used to write element by element, so a
// fault on element k left elements 0..k-1 in memory. The host commits none of
// them: `masked_stores_at_a_guard_page` in `differential/veh.rs` measured it,
// and also measured which bytes may fault. A VMASKMOV element the mask clears
// never faults; MASKMOVDQU on this host checks all sixteen bytes whatever the
// mask says. These tests hold the same rules on every backing and in both
// modes, and add the one thing the host cannot be asked in-process: the wrap at
// the top of a 32-bit address space.
// ---------------------------------------------------------------------------

/// A masked store's operand: its bytes, its width and its element size.
struct MaskedForm {
    name: &'static str,
    code: &'static [u8],
    width: usize,
    elem: usize,
}

/// `vmaskmovps [rdi/edi], ymm1, ymm2` (mask ymm1, data ymm2).
const VMASKMOVPS_Y: MaskedForm = MaskedForm {
    name: "vmaskmovps ymm",
    code: &[0xC4, 0xE2, 0x75, 0x2E, 0x17],
    width: 32,
    elem: 4,
};
/// `vpmaskmovq [rdi/edi], xmm1, xmm2` (mask xmm1, data xmm2).
const VPMASKMOVQ_X: MaskedForm = MaskedForm {
    name: "vpmaskmovq xmm",
    code: &[0xC4, 0xE2, 0xF1, 0x8E, 0x17],
    width: 16,
    elem: 8,
};
/// `maskmovdqu xmm2, xmm1`: data xmm2, mask xmm1, destination `DS:[rdi/edi]`.
const MASKMOVDQU: MaskedForm = MaskedForm {
    name: "maskmovdqu",
    code: &[0x66, 0x0F, 0xF7, 0xD1],
    width: 16,
    elem: 1,
};
/// `vmaskmovdqu xmm2, xmm1`, the VEX form of the same.
const VMASKMOVDQU: MaskedForm = MaskedForm {
    name: "vmaskmovdqu",
    code: &[0xC5, 0xF9, 0xF7, 0xD1],
    width: 16,
    elem: 1,
};
const MASKED_FORMS: [MaskedForm; 4] = [VMASKMOVPS_Y, VPMASKMOVQ_X, MASKMOVDQU, VMASKMOVDQU];

/// The data register's bytes: distinct, and none equal to the page fill.
fn masked_data() -> [u8; 32] {
    std::array::from_fn(|i| 0x40 + i as u8)
}

/// Load `mask` (one flag per element) into YMM1 and the data into YMM2.
fn arm_masked<M: MemoryTrait>(e: &mut Engine<M>, form: &MaskedForm, at: u64, selected: &[bool]) {
    let mut mask = [0u8; 32];
    for (i, &on) in selected.iter().enumerate() {
        let lane = &mut mask[i * form.elem..(i + 1) * form.elem];
        lane.fill(if on { 0x80 } else { 0x7F });
    }
    let data = masked_data();
    let split = |b: &[u8; 32]| {
        [
            u128::from_le_bytes(b[..16].try_into().unwrap()),
            u128::from_le_bytes(b[16..].try_into().unwrap()),
        ]
    };
    e.ymm_write(Register::YMM1, split(&mask));
    e.ymm_write(Register::YMM2, split(&data));
    e.reg_write(Register::RDI, at);
}

/// Every write hook call, in order.
#[derive(Default)]
struct MaskedWrites(Vec<(u64, Vec<u8>)>);
impl<M: MemoryTrait> HookManager<M> for MaskedWrites {
    fn on_mem_write(&mut self, _: &mut Engine<M>, at: u64, data: &[u8]) -> remu64::Result<()> {
        self.0.push((at, data.to_vec()));
        Ok(())
    }
}

/// A masked store that runs off a writable page commits none of itself, on
/// any backing, in either mode, whether the next page is absent or read-only.
/// After the page is repaired the same instruction lands whole.
#[test]
fn masked_stores_do_not_commit_a_prefix_on_a_fault() {
    fn check<M: MemoryTrait>(mut e: Engine<M>, form: &MaskedForm, near: usize, protected: bool) {
        let what = format!("{} with {near} writable bytes", form.name);
        let n = form.width / form.elem;
        let site = READ_ONLY - near as u64;
        arm_masked(&mut e, form, site, &vec![true; n]);
        let mut writes = MaskedWrites::default();
        let end = CODE + form.code.len() as u64;
        let result = e.emu_start_with_hooks(CODE, end, 0, 1, &mut writes);

        let mut below = [0; 32];
        e.memory.read(READ_ONLY - 32, &mut below).unwrap();
        assert_eq!(below, [0xA5; 32], "{what}: a prefix was committed");
        let (address, size, kind) = match result {
            Err(EmulatorError::PermissionDenied {
                address,
                size,
                kind,
            }) if protected => (address, size, kind),
            Err(EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            }) if !protected => (address, size, kind),
            other => panic!("{what}: wrong fault {other:?}"),
        };
        assert_eq!(
            (address, size, kind),
            (READ_ONLY, form.width - near, AccessKind::Write),
            "{what}: the fault names the first refused byte and the rest of the store"
        );
        let data = masked_data();
        let pieces: Vec<(u64, Vec<u8>)> = (0..n)
            .map(|i| {
                let off = i * form.elem;
                (site + off as u64, data[off..off + form.elem].to_vec())
            })
            .collect();
        assert_eq!(writes.0, pieces, "{what}: the hook sees each element once");

        if protected {
            e.memory
                .protect(READ_ONLY, 0x1000, Permission::ALL)
                .unwrap();
        } else {
            e.memory.map(READ_ONLY, 0x1000, Permission::ALL).unwrap();
        }
        writes.0.clear();
        e.emu_start_with_hooks(CODE, end, 0, 1, &mut writes)
            .unwrap_or_else(|error| panic!("{what}: reissue failed: {error}"));
        let mut after = vec![0; form.width + 2];
        e.memory.read(site - 1, &mut after).unwrap();
        assert_eq!(after[0], 0xA5, "{what}: the byte below the store");
        assert_eq!(&after[1..=form.width], &data[..form.width], "{what}");
        assert_eq!(after[form.width + 1], 0, "{what}: the byte above the store");
        assert_eq!(writes.0, pieces, "{what}: reissue hook calls");
    }
    for form in &MASKED_FORMS {
        let nears: &[usize] = if form.elem == 1 {
            &[1, 8, 15]
        } else {
            &[form.elem, form.width - form.elem, form.elem / 2 + form.elem]
        };
        for mode in [EngineMode::Mode32, EngineMode::Mode64] {
            for &near in nears {
                for protected in [false, true] {
                    let base = || {
                        let mut base = OwnedMemory::new();
                        base.map(CODE, 0x1000, Permission::ALL).unwrap();
                        base.write(CODE, form.code).unwrap();
                        base.map(DATA, 0x1000, Permission::ALL).unwrap();
                        base.write(READ_ONLY - 32, &[0xA5; 32]).unwrap();
                        if protected {
                            base.map(READ_ONLY, 0x1000, Permission::READ).unwrap();
                        }
                        base
                    };
                    check(Engine::new_memory(mode, base()), form, near, protected);
                    check(
                        Engine::new_memory(mode, CowMemory::new(base())),
                        form,
                        near,
                        protected,
                    );
                    let mut metered = Engine::new_memory(mode, CowMemory::new(base()));
                    metered.set_host_byte_limit(Some(4 * 4096)).unwrap();
                    check(metered, form, near, protected);
                }
            }
        }
    }
}

/// A VMASKMOV element whose mask bit is clear is not checked: the selected
/// elements land although the cleared one lies on a page that is not there.
/// MASKMOVDQU is the opposite on this host, so the same shape faults there,
/// even with an empty mask, and writes nothing.
#[test]
fn a_cleared_mask_bit_decides_a_fault_for_vmaskmov_but_not_for_maskmovdqu() {
    for form in &MASKED_FORMS {
        for mask_kind in ["in-page", "empty"] {
            let n = form.width / form.elem;
            let near = form.width / 2;
            let site = LONE + 0x1000 - near as u64;
            let mut e = engine();
            e.memory
                .map(LONE, 0x1000, Permission::READ | Permission::WRITE)
                .unwrap();
            e.memory.write(CODE, form.code).unwrap();
            let selected: Vec<bool> = (0..n)
                .map(|i| mask_kind == "in-page" && (i + 1) * form.elem <= near)
                .collect();
            arm_masked(&mut e, form, site, &selected);
            let result = e.emu_start(CODE, CODE + form.code.len() as u64, 0, 1);
            let mut page = [0u8; 32];
            e.memory.read(LONE + 0x1000 - 32, &mut page).unwrap();
            let what = format!("{} with an {mask_kind} mask", form.name);
            if form.elem == 1 {
                match result {
                    Err(EmulatorError::UnmappedMemory {
                        address,
                        size,
                        kind: AccessKind::Write,
                    }) => assert_eq!(
                        (address, size),
                        (LONE + 0x1000, form.width - near),
                        "{what}"
                    ),
                    other => panic!("{what}: MASKMOVDQU must fault here, got {other:?}"),
                }
                assert_eq!(page, [0; 32], "{what}: nothing is written");
            } else {
                result.unwrap_or_else(|error| panic!("{what}: a cleared element faulted: {error}"));
                let data = masked_data();
                let mut expected = [0u8; 32];
                if mask_kind == "in-page" {
                    expected[32 - near..].copy_from_slice(&data[..near]);
                }
                assert_eq!(page, expected, "{what}");
            }
        }
    }
}

/// At the top of a 32-bit address space each element's offset wraps, as the
/// gather forms' already did: the bytes past `0xFFFF_FFFF` land at the bottom
/// of memory, not at `0x1_0000_0000`. And if the bottom page is missing, the
/// fault is reported there and the elements below the wrap stay unwritten.
#[test]
fn masked_stores_and_loads_wrap_at_the_top_of_a_32_bit_address_space() {
    const TOP: u64 = 0xFFFF_F000;
    let data = masked_data();
    for form in &MASKED_FORMS {
        let n = form.width / form.elem;
        let site = 0xFFFF_FFF8u64;
        for bottom_mapped in [true, false] {
            let what = format!("{} (bottom page mapped: {bottom_mapped})", form.name);
            let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
            e.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
            e.memory.write(CODE, form.code).unwrap();
            e.memory
                .map(TOP, 0x1000, Permission::READ | Permission::WRITE)
                .unwrap();
            if bottom_mapped {
                e.memory
                    .map(0, 0x1000, Permission::READ | Permission::WRITE)
                    .unwrap();
            }
            arm_masked(&mut e, form, site, &vec![true; n]);
            let result = e.emu_start(CODE, CODE + form.code.len() as u64, 0, 1);
            let mut top = [0u8; 8];
            e.memory.read(site, &mut top).unwrap();
            if bottom_mapped {
                result.unwrap_or_else(|error| panic!("{what}: {error}"));
                assert_eq!(top, data[..8], "{what}: below the wrap");
                let mut bottom = vec![0u8; form.width - 8];
                e.memory.read(0, &mut bottom).unwrap();
                assert_eq!(bottom, data[8..form.width], "{what}: past the wrap");
            } else {
                match result {
                    Err(EmulatorError::UnmappedMemory {
                        address: 0,
                        size,
                        kind: AccessKind::Write,
                    }) => assert_eq!(size, form.width - 8, "{what}"),
                    other => panic!("{what}: expected a fault at address 0, got {other:?}"),
                }
                assert_eq!(top, [0; 8], "{what}: nothing below the wrap");
            }
        }
    }

    // The load direction of VMASKMOVPS: `vmaskmovps ymm0, ymm1, [edi]`.
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    e.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    e.memory
        .write(CODE, &[0xC4, 0xE2, 0x75, 0x2C, 0x07])
        .unwrap();
    e.memory.map(TOP, 0x1000, Permission::READ).unwrap();
    e.memory.map(0, 0x1000, Permission::READ).unwrap();
    // `write_code` is the host's door and ignores the pages' missing WRITE.
    e.memory.write_code(0xFFFF_FFF8, &data[..8]).unwrap();
    e.memory.write_code(0, &data[8..]).unwrap();
    arm_masked(&mut e, &VMASKMOVPS_Y, 0xFFFF_FFF8, &[true; 8]);
    e.emu_start(CODE, CODE + 5, 0, 1).unwrap();
    let [lo, hi] = e.ymm_read(Register::YMM0);
    assert_eq!(
        (lo.to_le_bytes(), hi.to_le_bytes()),
        (
            <[u8; 16]>::try_from(&data[..16]).unwrap(),
            <[u8; 16]>::try_from(&data[16..]).unwrap()
        ),
        "the load wraps too"
    );
}
