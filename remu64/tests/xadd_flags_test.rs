use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

/// `xadd` is an addition, so its flags must match the equivalent `add`.
/// It used to ask the shared flag helper for SUBTRACTION semantics, which
/// left OF (and CF, for other operands) computed by the wrong rule.
///
/// Operands are the ones a VMProtect-protected sample reaches at
/// `0x111718fd`: two negative dwords summing to a positive one, so
/// signed overflow is set and `jge` must fall through. Under the
/// subtraction rule OF came out 0, the `jge` was taken, and the VM
/// branched to an unmapped address.
fn flags_after(code: &[u8], ecx: u64, edx: u64) -> (u64, u64, Flags) {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.reg_write(Register::RCX, ecx);
    engine.reg_write(Register::RDX, edx);
    engine.memory.write(0x1000, code).unwrap();
    engine.emu_start(0x1000, 0, 0, 1).unwrap();
    (
        engine.reg_read(Register::ECX),
        engine.reg_read(Register::EDX),
        engine.flags_read(),
    )
}

#[test]
fn xadd_sets_addition_flags_not_subtraction_flags() {
    const ECX: u64 = 0x89ab_2714;
    const EDX: u64 = 0x91ab_1fb0;

    let (xadd_ecx, xadd_edx, xadd_flags) = flags_after(&[0x0F, 0xC1, 0xD1], ECX, EDX); // xadd ecx, edx
    let (add_ecx, _, add_flags) = flags_after(&[0x01, 0xD1], ECX, EDX); // add ecx, edx

    // The exchange half is unaffected by this fix.
    assert_eq!(xadd_ecx, 0x1b56_46c4, "sum written to destination");
    assert_eq!(xadd_edx, ECX, "original destination written to source");

    assert_eq!(xadd_ecx, add_ecx, "xadd and add must agree on the sum");
    for flag in [
        Flags::CF,
        Flags::ZF,
        Flags::SF,
        Flags::OF,
        Flags::AF,
        Flags::PF,
    ] {
        assert_eq!(
            xadd_flags.contains(flag),
            add_flags.contains(flag),
            "xadd and add disagree on {flag:?}"
        );
    }

    // Signed overflow: negative + negative landing on a positive result.
    assert!(xadd_flags.contains(Flags::OF), "OF must be set");
    assert!(!xadd_flags.contains(Flags::SF), "SF must be clear");
}

#[test]
fn xadd_on_one_register_doubles_it_because_src_is_written_first() {
    // SDM: TEMP ← SRC + DEST; SRC ← DEST; DEST ← TEMP. На одном регистре
    // последней пишется сумма. Измерено на хосте: `xadd rax, rax` при 3 → 6.
    // Прежняя редакция писала DEST, потом SRC, и получала 3.
    let (ecx, _, _) = flags_after(&[0x0F, 0xC1, 0xC9], 3, 0); // xadd ecx, ecx
    assert_eq!(ecx, 6);
}

#[test]
fn xadd_overflow_flag_drives_jge() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.reg_write(Register::RCX, 0x89ab_2714);
    engine.reg_write(Register::RDX, 0x91ab_1fb0);
    // xadd ecx, edx ; jge +2 ; nop ; nop
    engine
        .memory
        .write(0x1000, &[0x0F, 0xC1, 0xD1, 0x7D, 0x02, 0x90, 0x90])
        .unwrap();
    engine.emu_start(0x1000, 0, 0, 2).unwrap();

    // SF=0, OF=1 => SF != OF => jge not taken.
    assert_eq!(
        engine.reg_read(Register::RIP),
        0x1005,
        "jge must fall through"
    );
}
