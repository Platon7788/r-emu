//! Public-API acceptance case, also compiled as an independent downstream crate.
//! All numeric answers below are exact in binary64; no native AVX is required.
use remu64::{
    AccessKind, CowMemory, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register,
    memory::MemoryTrait as _,
};
use std::sync::Arc;

type Fork = Engine<CowMemory<Arc<OwnedMemory>>>;
const PC: u64 = 0x1000;
const DATA: u64 = 0x3000;
const OUT: u64 = DATA + 8;
const MISSING: u64 = 0x9000;
const SENTINEL: u64 = 0x55aa;
const STOP: u64 = PC + 13;

fn fork_point() -> Fork {
    let mut base = OwnedMemory::new();
    base.map(PC, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    base.map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    base.write_code(
        PC,
        &[
            0xf2, 0x0f, 0x10, 0x07, // movsd xmm0,[rdi]
            0xf2, 0x0f, 0x5e, 0xc1, // divsd xmm0,xmm1
            0xf2, 0x0f, 0x11, 0x47, 0x08, // movsd [rdi+8],xmm0
            0xf2, 0x0f, 0x10, 0x16, // movsd xmm2,[rsi]
        ],
    )
    .unwrap();
    base.write_u64(DATA, 1.0f64.to_bits()).unwrap();
    base.write_u64(OUT, SENTINEL).unwrap();
    let mut parent = Engine::new_memory(EngineMode::Mode64, CowMemory::new(Arc::new(base)));
    parent.memory.write_u64(DATA, 12.0f64.to_bits()).unwrap();
    parent.cpu.rip = PC;
    parent.cpu.mxcsr = 0x1f84;
    parent.reg_write(Register::RDI, DATA);
    parent.reg_write(Register::RSI, MISSING);
    parent.ymm_write(Register::YMM0, [0x1234, u128::MAX]);
    parent
}

fn probe(child: &mut Fork, fail: bool) {
    let divisor = if fail { 4.0f64 } else { 2.0 };
    child.xmm_write(Register::XMM1, u128::from(divisor.to_bits()));
    child.cpu.mxcsr = if fail { 0x5f80 } else { 0x1f80 };
    let result = child.emu_start(PC, if fail { STOP + 4 } else { STOP }, 0, 4);
    if fail {
        assert!(
            matches!(
                result,
                Err(EmulatorError::UnmappedMemory {
                    address: MISSING,
                    kind: AccessKind::Read,
                    ..
                })
            ),
            "{result:?}"
        );
    } else {
        result.unwrap();
    }
    let expected = if fail { 3.0f64 } else { 6.0 }.to_bits();
    // A non-REP load that returns a data fault leaves the public Engine RIP
    // past the decoded instruction. Its typed error identifies the data address.
    assert_eq!(child.cpu.rip, if fail { STOP + 4 } else { STOP });
    assert_eq!(
        child.ymm_read(Register::YMM0),
        [u128::from(expected), u128::MAX]
    );
    assert_eq!(child.memory.read_u64(OUT).unwrap(), expected);
}

#[test]
fn forks_inherit_current_overlay_but_not_each_others_results() {
    for fail_first in [false, true] {
        let mut parent = fork_point();
        let mut first = parent.clone();
        let mut second = parent.clone();
        let entry = parent.context_save();

        // The forks already exist when their parent changes this same page.
        parent.memory.write_u64(DATA, 24.0f64.to_bits()).unwrap();
        probe(&mut first, fail_first);
        assert!(remu64::trace::diff(&entry, &second.cpu).is_empty());
        assert_eq!(second.memory.read_u64(DATA).unwrap(), 12.0f64.to_bits());
        assert_eq!(second.memory.read_u64(OUT).unwrap(), SENTINEL);
        probe(&mut second, !fail_first);
        let second_cpu = second.context_save();
        let second_output = second.memory.read_u64(OUT).unwrap();
        let first_output = first.memory.read_u64(OUT).unwrap();
        assert_ne!(first_output, second_output);

        // Reset drops *this child's* whole overlay, including inherited data.
        // It is not a jump back to its fork point, nor a CPU restore.
        let first_cpu = first.context_save();
        first.memory.reset_to_base();
        assert_eq!(first.memory.read_u64(DATA).unwrap(), 1.0f64.to_bits());
        assert_eq!(first.memory.read_u64(OUT).unwrap(), SENTINEL);
        assert!(remu64::trace::diff(&first_cpu, &first.cpu).is_empty());
        assert!(remu64::trace::diff(&second_cpu, &second.cpu).is_empty());
        assert_eq!(second.memory.read_u64(DATA).unwrap(), 12.0f64.to_bits());
        assert_eq!(second.memory.read_u64(OUT).unwrap(), second_output);
        assert!(remu64::trace::diff(&entry, &parent.cpu).is_empty());
        assert_eq!(parent.memory.read_u64(DATA).unwrap(), 24.0f64.to_bits());
        assert_eq!(parent.memory.read_u64(OUT).unwrap(), SENTINEL);
        eprintln!(
            "fork-reset fail_first={fail_first} first={} base={} reset_out={:#x} sibling={} parent={}",
            f64::from_bits(first_output),
            f64::from_bits(first.memory.read_u64(DATA).unwrap()),
            first.memory.read_u64(OUT).unwrap(),
            f64::from_bits(second.memory.read_u64(OUT).unwrap()),
            f64::from_bits(parent.memory.read_u64(DATA).unwrap()),
        );
    }
}

#[path = "forked_fetch.rs"]
mod forked_fetch;
