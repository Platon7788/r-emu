//! Read-only synthetic byte windows: an arithmetic opcode or a truncated MOV.
use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{
    AccessKind, CowMemory, EmulatorError, Engine, EngineMode, FaultOutcome, HookManager,
    OwnedMemory, Permission, Register, Result, RunStop,
};

const AT: u64 = 0x1000;
const PAGE: u64 = 4096;
const LEN: usize = 2;
const RX: Permission = Permission::READ.union(Permission::EXEC);

struct Thin {
    start: u64,
    wrapped16: bool,
    code: [u8; 16],
    extent: usize,
    deny_tail: bool,
    executable: bool,
    deny_second_exec: bool,
    refuse_short_read: bool,
}
impl Thin {
    fn new(prefix: [u8; LEN], extent: usize) -> Self {
        let mut code = [0x90; 16];
        code[..LEN].copy_from_slice(&prefix);
        Self {
            start: AT,
            wrapped16: false,
            code,
            extent,
            deny_tail: false,
            executable: true,
            deny_second_exec: false,
            refuse_short_read: false,
        }
    }

    fn offset(&self, address: u64) -> Option<usize> {
        if self.wrapped16 {
            Some(usize::from(
                u16::try_from(address).ok()?.wrapping_sub(self.start as u16),
            ))
        } else {
            usize::try_from(address.checked_sub(self.start)?).ok()
        }
    }

    fn address(&self, offset: usize) -> u64 {
        let address = self.start + offset as u64;
        if self.wrapped16 {
            address & 0xffff
        } else {
            address
        }
    }

    fn fault(&self, address: u64, size: usize) -> EmulatorError {
        if self.deny_tail {
            EmulatorError::PermissionDenied {
                address,
                size,
                kind: AccessKind::Read,
            }
        } else {
            missing(address, size)
        }
    }
}
fn missing(address: u64, size: usize) -> EmulatorError {
    EmulatorError::UnmappedMemory {
        address,
        size,
        kind: AccessKind::Read,
    }
}
fn immutable() -> EmulatorError {
    EmulatorError::InvalidArgument("fixed read-only test backing".into())
}
impl MemoryTrait<PAGE> for Thin {
    fn find_region(&self, _: u64) -> Option<MemoryRegionRef<'_>> {
        None
    }
    fn find_region_mut(&mut self, _: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }
    fn permissions(&self, p: u64) -> Result<Permission> {
        let offset = self.offset(p).unwrap_or(usize::MAX);
        if offset < self.extent {
            Ok(
                if self.executable && !(self.deny_second_exec && offset == 1) {
                    RX
                } else {
                    Permission::READ
                },
            )
        } else if self.deny_tail && offset < self.code.len() {
            Ok(Permission::NONE)
        } else {
            Err(missing(p, 1))
        }
    }
    fn read(&self, p: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let begin = self.offset(p).unwrap_or(usize::MAX);
        if begin >= self.extent {
            return Err(self.fault(p, buf.len()));
        }
        if self.refuse_short_read && buf.len() == LEN {
            return Err(EmulatorError::PermissionDenied {
                address: p,
                size: buf.len(),
                kind: AccessKind::Read,
            });
        }
        let count = self.extent - begin;
        if count < buf.len() {
            // Report the exact first unavailable byte without publishing a prefix.
            return Err(self.fault(self.address(self.extent), buf.len() - count));
        }
        buf.copy_from_slice(&self.code[begin..begin + buf.len()]);
        Ok(())
    }
    fn map(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(immutable())
    }
    fn unmap(&mut self, _: u64, _: usize) -> Result<()> {
        Err(immutable())
    }
    fn protect(&mut self, _: u64, _: usize, _: Permission) -> Result<()> {
        Err(immutable())
    }
}

#[derive(Default)]
struct Report {
    fetch: Vec<(u64, usize)>,
    fault: Vec<(AccessKind, u64, usize)>,
    protection: Vec<(AccessKind, u64, usize)>,
}
impl<M: MemoryTrait<PAGE>> HookManager<M, PAGE> for Report {
    fn on_fetch(&mut self, _: &mut Engine<M, PAGE>, at: u64, len: usize) -> Result<()> {
        self.fetch.push((at, len));
        Ok(())
    }
    fn on_mem_fault(
        &mut self,
        _: &mut Engine<M, PAGE>,
        kind: AccessKind,
        at: u64,
        len: usize,
    ) -> Result<FaultOutcome> {
        self.fault.push((kind, at, len));
        Ok(FaultOutcome::Declined)
    }
    fn on_prot_fault(
        &mut self,
        _: &mut Engine<M, PAGE>,
        kind: AccessKind,
        at: u64,
        len: usize,
    ) -> Result<FaultOutcome> {
        self.protection.push((kind, at, len));
        Ok(FaultOutcome::Declined)
    }
}

fn execute_short<M: MemoryTrait<PAGE>>(e: &mut Engine<M, PAGE>, ip: u64) {
    e.reg_write(Register::EAX, 41);
    let mut access = Report::default();
    let r = e.emu_start_with_hooks(ip, ip + 2, 0, 1, &mut access);
    assert!(
        r.is_ok(),
        "a complete INC before a hole was refused: {r:?}; fault={:?}",
        access.fault
    );
    assert_eq!(e.reg_read(Register::EAX), 42);
    assert_eq!(e.reg_read(Register::RIP), ip + 2);
    assert!(access.fault.is_empty());
    assert!(access.protection.is_empty());
    assert_eq!(access.fetch.len(), 1);
}

#[test]
fn a_cold_thin_window_does_not_need_unconsumed_bytes() {
    let mut e = Engine::new_memory(EngineMode::Mode64, Thin::new([0xff, 0xc0], LEN));
    execute_short(&mut e, AT);
}

#[test]
fn a_warm_thin_window_has_the_same_dependency_set_as_cold() {
    let mut e = Engine::new_memory(EngineMode::Mode64, Thin::new([0xff, 0xc0], 16));
    execute_short(&mut e, AT);
    e.memory.extent = LEN;
    execute_short(&mut e, AT);
}

#[test]
fn a_protected_tail_is_ignored_but_the_consumed_prefix_still_needs_execute_rights() {
    let mut m = Thin::new([0xff, 0xc0], LEN);
    m.deny_tail = true;
    let mut e = Engine::new_memory(EngineMode::Mode64, m);
    execute_short(&mut e, AT);
    e.memory.executable = false;
    let mut access = Report::default();
    let failure = e
        .emu_start_with_hooks(AT, 0, 0, 1, &mut access)
        .unwrap_err();
    assert!(matches!(
        failure,
        EmulatorError::PermissionDenied {
            address: AT,
            kind: AccessKind::Fetch,
            ..
        }
    ));
    assert_eq!(e.reg_read(Register::EAX), 42);
    assert_eq!(e.reg_read(Register::RIP), AT);
    assert!(access.fault.is_empty());
    assert!(matches!(
        access.protection.as_slice(),
        [(AccessKind::Fetch, AT, _)]
    ));

    for warm in [false, true] {
        let m = Thin::new([0xff, 0xc0], LEN);
        let mut e = Engine::new_memory(EngineMode::Mode64, m);
        if warm {
            execute_short(&mut e, AT);
        }
        e.reg_write(Register::EAX, 41);
        e.memory.deny_second_exec = true;
        let mut access = Report::default();
        let error = e
            .emu_start_with_hooks(AT, 0, 0, 1, &mut access)
            .unwrap_err();
        assert!(matches!(error, EmulatorError::PermissionDenied {
            address, size: 1, kind: AccessKind::Fetch,
        } if address == AT + 1));
        assert_eq!(
            (e.reg_read(Register::EAX), e.reg_read(Register::RIP)),
            (41, AT)
        );
        assert!(access.fault.is_empty());
        assert!(access.protection.is_empty()); // exact-byte refusal is not repaired implicitly
    }

    let mut m = Thin::new([0xff, 0xc0], LEN);
    m.refuse_short_read = true;
    let mut e = Engine::new_memory(EngineMode::Mode64, m);
    let mut access = Report::default();
    let error = e
        .emu_start_with_hooks(AT, 0, 0, 1, &mut access)
        .unwrap_err();
    assert!(matches!(
        error,
        EmulatorError::PermissionDenied {
            address: AT,
            size: LEN,
            kind: AccessKind::Fetch
        }
    ));
    assert_eq!(access.fetch, [(AT, 16)]);
    assert_eq!(access.protection, [(AccessKind::Fetch, AT, LEN)]);
    assert!(access.fault.is_empty());
    assert_eq!(
        (e.reg_read(Register::EAX), e.reg_read(Register::RIP)),
        (0, AT)
    );
}

#[test]
fn a_thin_continuation_can_complete_a_straddling_instruction() {
    let ip = AT + PAGE - 1;
    let mut m = Thin::new([0xff, 0xc0], LEN);
    m.start = ip;
    let mut e = Engine::new_memory(EngineMode::Mode64, m);
    for result in [1, 2] {
        let mut access = Report::default();
        e.emu_start_with_hooks(ip, ip + 2, 0, 1, &mut access)
            .unwrap();
        assert_eq!(e.reg_read(Register::EAX), result);
        assert_eq!(access.fetch, [(ip, 1), (AT + PAGE, 16)]);
        assert!(access.fault.is_empty());
        assert!(access.protection.is_empty());
    }
}

#[test]
fn thin_continuation_honors_the_mode16_ip_wrap() {
    let ip = 0xffff;
    let mut m = Thin::new([0xff, 0xc0], LEN); // INC AX
    m.start = ip;
    m.wrapped16 = true;
    let mut e = Engine::new_memory(EngineMode::Mode16, m);
    for ax in [1, 2] {
        let mut access = Report::default();
        e.emu_start_with_hooks(ip, 1, 0, 1, &mut access).unwrap();
        assert_eq!(
            (e.reg_read(Register::AX), e.reg_read(Register::RIP)),
            (ax, 1)
        );
        assert_eq!(access.fetch, [(ip, 1), (0, 16)]);
        assert!(access.fault.is_empty());
        assert!(access.protection.is_empty());
    }
}

struct ResolveNeeded {
    outcome: FaultOutcome,
    extent_after_repair: usize,
    faults: usize,
    fetches: usize,
}
impl HookManager<Thin, PAGE> for ResolveNeeded {
    fn on_fetch(&mut self, _: &mut Engine<Thin, PAGE>, at: u64, len: usize) -> Result<()> {
        assert_eq!((at, len), (AT, 16));
        self.fetches += 1;
        Ok(())
    }

    fn on_mem_fault(
        &mut self,
        e: &mut Engine<Thin, PAGE>,
        kind: AccessKind,
        at: u64,
        len: usize,
    ) -> Result<FaultOutcome> {
        assert_eq!((kind, at, len), (AccessKind::Fetch, AT + 2, 14));
        self.faults += 1;
        if matches!(self.outcome, FaultOutcome::Handled) {
            e.memory.extent = self.extent_after_repair;
            // The repair may change the old prefix as well as add bytes.
            e.memory.code[..5].copy_from_slice(&[0xb8, 77, 0, 0, 0]);
        }
        Ok(self.outcome)
    }
}

#[test]
fn a_needed_suffix_can_be_repaired_or_stopped_without_a_second_fetch_event() {
    for (outcome, extent_after_repair, reason, value, ip) in [
        (FaultOutcome::Handled, 16, RunStop::Until, 77, AT + 5),
        (FaultOutcome::Handled, 5, RunStop::Until, 77, AT + 5),
        (FaultOutcome::Stop, 0, RunStop::Stopped, 9, AT),
    ] {
        let mut e = Engine::new_memory(EngineMode::Mode64, Thin::new([0xb8, 42], LEN));
        let mut hooks = ResolveNeeded {
            outcome,
            extent_after_repair,
            fetches: 0,
            faults: 0,
        };
        e.reg_write(Register::EAX, 9);
        assert_eq!(
            e.emu_start_with_reason(AT, AT + 5, 0, 0, &mut hooks)
                .unwrap(),
            reason
        );
        assert_eq!(
            (e.reg_read(Register::EAX), e.reg_read(Register::RIP)),
            (value, ip)
        );
        assert_eq!((hooks.fetches, hooks.faults), (1, 1));
    }

    for (initial, len, replacement, expected) in [
        ([0xff, 0xc0, 0, 0, 0], 2, &[0xb8, 77, 0, 0, 0][..], 77),
        ([0xb8, 77, 0, 0, 0], 5, &[0xff, 0xc0][..], 10),
    ] {
        let mut m = Thin::new([0; LEN], len);
        m.code[..5].copy_from_slice(&initial);
        m.executable = false;
        let mut e = Engine::new_memory(EngineMode::Mode64, m);
        e.reg_write(Register::EAX, 9);
        let mut hooks = ReplaceOnExecute {
            replacement,
            fetches: 0,
            faults: 0,
        };
        let end = AT + replacement.len() as u64;
        assert_eq!(
            e.emu_start_with_reason(AT, end, 0, 0, &mut hooks).unwrap(),
            RunStop::Until
        );
        assert_eq!(
            (e.reg_read(Register::EAX), e.reg_read(Register::RIP)),
            (expected, end)
        );
        assert_eq!((hooks.fetches, hooks.faults), (1, 1));
    }
}

struct ReplaceOnExecute<'a> {
    replacement: &'a [u8],
    fetches: usize,
    faults: usize,
}
impl HookManager<Thin, PAGE> for ReplaceOnExecute<'_> {
    fn on_fetch(&mut self, _: &mut Engine<Thin, PAGE>, at: u64, len: usize) -> Result<()> {
        assert_eq!((at, len), (AT, 16));
        self.fetches += 1;
        Ok(())
    }

    fn on_prot_fault(
        &mut self,
        e: &mut Engine<Thin, PAGE>,
        kind: AccessKind,
        at: u64,
        len: usize,
    ) -> Result<FaultOutcome> {
        assert_eq!((kind, at, len), (AccessKind::Fetch, AT, 1));
        self.faults += 1;
        e.memory.executable = true;
        let end = self.replacement.len();
        e.memory.code[..end].copy_from_slice(self.replacement);
        e.memory.extent = end;
        Ok(FaultOutcome::Handled)
    }
}

fn execute_truncated<M: MemoryTrait<PAGE>>(e: &mut Engine<M, PAGE>, ip: u64) {
    let mut access = Report::default();
    let end = ip + 2;
    e.reg_write(Register::EAX, 41);
    let error = e
        .emu_start_with_hooks(ip, 0, 0, 1, &mut access)
        .unwrap_err();
    assert!(
        matches!(error, EmulatorError::UnmappedMemory { address, kind: AccessKind::Fetch, size } if address == end && size != 0)
    );
    assert_eq!(e.reg_read(Register::EAX), 41);
    assert_eq!(e.reg_read(Register::RIP), ip);
    assert!(
        matches!(access.fault.as_slice(), [(AccessKind::Fetch, address, size)] if *address == end && *size != 0)
    );
}

#[test]
fn an_instruction_that_needs_the_hole_refuses_before_retirement() {
    let mut e = Engine::new_memory(EngineMode::Mode64, Thin::new([0xb8, 0x2a], LEN));
    execute_truncated(&mut e, AT);
}

#[test]
fn ordinary_owned_and_cow_page_edges_distinguish_the_same_instructions() {
    let end = AT + PAGE;
    let ip = end - 2;
    for (bytes, complete) in [([0xff, 0xc0], true), ([0xb8, 0x2a], false)] {
        let base = || {
            let mut base = OwnedMemory::<PAGE>::new();
            base.map(AT, PAGE as usize, RX).unwrap();
            base.write_code(ip, &bytes).unwrap();
            base
        };
        let mut owned = Engine::new_memory(EngineMode::Mode64, base());
        let mut cow = Engine::new_memory(EngineMode::Mode64, CowMemory::new(base()));
        if complete {
            execute_short(&mut owned, ip);
            execute_short(&mut owned, ip);
            execute_short(&mut cow, ip);
            execute_short(&mut cow, ip);
        } else {
            execute_truncated(&mut owned, ip);
            execute_truncated(&mut cow, ip);
        }
    }
}
