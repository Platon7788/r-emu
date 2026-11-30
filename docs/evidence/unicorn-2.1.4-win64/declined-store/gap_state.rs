use remu64::{
    AccessKind, CowMemory, EmulatorError, Engine, EngineMode, FaultOutcome, HookManager,
    OwnedMemory, Permission, Register, memory::MemoryTrait,
};
use std::fmt::Write as _;
const P: usize = 4096;
const PC: u64 = 0x1000;
type Mem = CowMemory<OwnedMemory>;
type Guest = Engine<Mem>;
#[derive(Default)]
struct Observer {
    faults: Vec<(u64, usize)>,
    code_site: Option<(u64, usize)>,
}
impl HookManager<Mem> for Observer {
    fn on_code(
        &mut self,
        _: &mut Guest,
        address: u64,
        size: usize,
    ) -> remu64::Result<remu64::HookAction> {
        self.code_site = Some((address, size));
        Ok(remu64::HookAction::Continue)
    }
    fn on_mem_fault(
        &mut self,
        _: &mut Guest,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        assert_eq!(kind, AccessKind::Write);
        self.faults.push((address, size));
        Ok(FaultOutcome::Declined)
    }
}
fn regset(bits: u32) -> Vec<Register> {
    use Register::*;
    if bits == 32 {
        vec![EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI]
    } else {
        vec![
            RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15,
        ]
    }
}
fn state(e: &Guest, bits: u32, case: &str, stage: &str, rs: &[Register]) {
    let mut row = format!(
        "S {bits} {case} {stage} {:x} {:x}",
        e.reg_read(Register::RIP),
        e.cpu.rflags.bits()
    );
    for &r in rs {
        write!(row, " {:x}", e.reg_read(r)).unwrap();
    }
    for page in [0, PC, 0x2000, 0x3000, 0x4000, 0x5000] {
        if !e.memory.is_mapped(page) {
            row.push_str(" -");
            continue;
        }
        let mut b = [0; P];
        e.memory.read(page, &mut b).unwrap();
        let perm = e.memory.permissions(page).unwrap().bits();
        write!(row, " {perm}:").unwrap();
        for x in b {
            write!(row, "{x:02x}").unwrap()
        }
    }
    println!("{row}");
}
fn main() {
    for (bits, mode) in [(32, EngineMode::Mode32), (64, EngineMode::Mode64)] {
        for (case, dest) in [("hole", 0x3011u64), ("seam", 0x2ffe)] {
            let mut b = OwnedMemory::new();
            let rw = Permission::READ | Permission::WRITE;
            b.map(PC, P, Permission::EXEC | Permission::READ).unwrap();
            b.write_code(PC, &[0x89, 0x11]).unwrap();
            for (page, fill) in [(0x2000, 0xa5), (0x4000, 0x5a)] {
                b.map(page, P, rw).unwrap();
                b.write(page, &[fill; P]).unwrap();
            }
            let mut e = Guest::new_memory(mode, Mem::new(b));
            e.set_host_byte_limit(Some(if case == "hole" { 0 } else { 8192 }))
                .unwrap();
            let rs = regset(bits);
            for (i, &r) in rs.iter().enumerate() {
                e.reg_write(
                    r,
                    if bits == 64 {
                        0x1122334400000100 + i as u64
                    } else {
                        0x10100 + i as u64
                    },
                );
            }
            e.reg_write(Register::EDX, 0x12345678);
            e.reg_write(Register::ECX, dest);
            e.reg_write(Register::RIP, PC);
            e.cpu.rflags = remu64::Flags::from_bits_retain(0x247);
            state(&e, bits, case, "before", &rs);
            let mut hook = Observer::default();
            let err = e
                .emu_start_with_hooks(PC, PC + 2, 0, 1, &mut hook)
                .unwrap_err();
            let EmulatorError::UnmappedMemory {
                address,
                size,
                kind: AccessKind::Write,
            } = err
            else {
                panic!("{err:?}")
            };
            println!("E {bits} {case} {address:x} {size}");
            for (a, n) in &hook.faults {
                println!("F {bits} {case} {a:x} {n}");
            }
            state(&e, bits, case, "refused", &rs);
            e.set_host_byte_limit(Some(3 * P as u64)).unwrap();
            e.memory.map(0x3000, P, rw).unwrap();
            state(&e, bits, case, "mapped", &rs);
            // This fixed scalar MOV made no guest write on refusal. The
            // post-error architectural RIP is not its restart address.
            let (resume, width) = hook.code_site.expect("the decoded store site");
            assert_eq!(width, 2);
            e.emu_start(resume, PC + 2, 0, 1).unwrap();
            state(&e, bits, case, "resumed", &rs);
        }
    }
}
