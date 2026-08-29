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
    AccessKind, CowMemory, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register,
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
    ) -> remu64::Result<bool> {
        self.calls += 1;
        e.memory
            .protect(address & !0xFFF, 0x1000, Permission::ALL)?;
        e.emu_stop();
        Ok(true)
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
    ) -> remu64::Result<bool> {
        assert_eq!(kind, AccessKind::Fetch);
        self.mapped += 1;
        let page = address & !0xFFF;
        e.memory
            .map(page, 0x1000, Permission::READ | Permission::WRITE)?;
        e.memory.write_code(page, &MOV_RAX_7)?;
        Ok(true)
    }

    fn on_prot_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        _size: usize,
    ) -> remu64::Result<bool> {
        assert_eq!(kind, AccessKind::Fetch);
        self.granted += 1;
        e.memory
            .protect(address & !0xFFF, 0x1000, Permission::ALL)?;
        Ok(true)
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
    ) -> remu64::Result<bool> {
        self.mem_faults.push((kind, address, size));
        Ok(false)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<Cow>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<bool> {
        self.prot_faults.push((kind, address, size));
        Ok(false)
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
    ) -> remu64::Result<bool> {
        self.mapped += 1;
        e.memory.map(
            address & !0xFFF,
            0x1000,
            Permission::READ | Permission::WRITE,
        )?;
        Ok(true)
    }

    fn on_prot_fault(
        &mut self,
        _e: &mut Engine<Cow>,
        _kind: AccessKind,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<bool> {
        self.prot_faults += 1;
        Ok(false)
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
