use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

/// In 64-bit mode, writing EAX/EBX/ECX/EDX (32-bit register names)
/// architecturally zero-extends into the full 64-bit RAX/RBX/RCX/RDX. CPUID
/// writes all four; poison their upper 32 bits before the call and confirm
/// the upper halves come back zero rather than whatever was there before —
/// the register's actual low-32-bit *content* is not the point of this test
/// (that is host-CPUID-family-dependent for leaf 1, and fixed but otherwise
/// unremarkable for the others), only that the write does not merge into the
/// stale upper half.
#[test]
fn cpuid_zero_extends_all_four_destination_registers() {
    const POISON: u64 = 0xFFFF_FFFF_0000_0000;

    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    // cpuid
    engine.memory.write(0x1000, &[0x0F, 0xA2]).unwrap();

    for leaf in [0x0u64, 0x1, 0x2, 0x7, 0x8000_0000, 0x8000_0001, 0x8000_0002] {
        engine.reg_write(Register::RAX, POISON | leaf);
        engine.reg_write(Register::RBX, POISON | 0x1111_1111);
        engine.reg_write(Register::RCX, POISON | 0x2222_2222);
        engine.reg_write(Register::RDX, POISON | 0x3333_3333);

        engine.emu_start(0x1000, 0, 0, 1).unwrap();

        assert_eq!(
            engine.reg_read(Register::RAX) >> 32,
            0,
            "CPUID leaf {leaf:#x} must zero-extend EAX into RAX"
        );
        assert_eq!(
            engine.reg_read(Register::RBX) >> 32,
            0,
            "CPUID leaf {leaf:#x} must zero-extend EBX into RBX"
        );
        assert_eq!(
            engine.reg_read(Register::RCX) >> 32,
            0,
            "CPUID leaf {leaf:#x} must zero-extend ECX into RCX"
        );
        assert_eq!(
            engine.reg_read(Register::RDX) >> 32,
            0,
            "CPUID leaf {leaf:#x} must zero-extend EDX into RDX"
        );
    }
}

/// Leaf 2 used to return all zeros "for simplicity". AL = 0 would tell a
/// guest to execute CPUID leaf 2 *zero* times, which no processor says;
/// the SDM fixes AL at 01H.
///
/// The other three bytes of EAX and the whole of EBX, ECX and EDX are the
/// null descriptor with bit 31 clear — the engine answers no leaf 04H, so
/// this is "one iteration, no descriptors" rather than descriptor FFH
/// pointing at a leaf that has nothing to say. Asserted in full so that a
/// later change to the descriptor bytes has to come through here.
#[test]
fn leaf_two_reports_one_iteration() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    // cpuid
    engine.memory.write(0x1000, &[0x0F, 0xA2]).unwrap();

    engine.reg_write(Register::RAX, 0x2);
    engine.reg_write(Register::RCX, 0);
    engine.emu_start(0x1000, 0, 0, 1).unwrap();

    let eax = engine.reg_read(Register::RAX);
    assert_eq!(
        eax & 0xFF,
        0x01,
        "CPUID leaf 2 AL is architecturally 01H (one iteration), got EAX={eax:#010x}"
    );
    assert_eq!(eax, 0x0000_0001, "leaf 2 EAX above AL is null descriptors");
    assert_eq!(
        engine.reg_read(Register::RBX),
        0,
        "leaf 2 EBX is null descriptors"
    );
    assert_eq!(
        engine.reg_read(Register::RCX),
        0,
        "leaf 2 ECX is null descriptors"
    );
    assert_eq!(
        engine.reg_read(Register::RDX),
        0,
        "leaf 2 EDX is null descriptors"
    );
}
