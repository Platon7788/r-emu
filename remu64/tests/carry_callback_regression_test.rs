//! INC/DEC do not own CF: deliberate write/repair callback changes must survive.
//! These are separate from the immutable original thirteen fault-state cases.
use remu64::memory::MemoryTrait as _;
use remu64::{
    AccessKind, Engine, EngineMode, FaultOutcome, HookManager, OwnedMemory, Permission, Register,
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0xa000;
const PAGE: usize = 0x1000;
const CF: u64 = 1;
const STATUS: u64 = 0x0cd5; // arithmetic flags and DF
const DF: u64 = 0x0400;

#[derive(Clone, Copy, PartialEq)]
enum ChangeAt {
    Write,
    ProtectionRepair,
}
struct FlipCarry {
    at: ChangeAt,
    initial_cf: bool,
    writes: usize,
    repairs: usize,
    expected: u64,
}
impl FlipCarry {
    fn flip(&self, engine: &mut Engine<OwnedMemory>) {
        let before = engine.reg_read(Register::RFLAGS);
        assert_eq!(
            before & CF != 0,
            self.initial_cf,
            "callback must see the incoming CF"
        );
        engine.reg_write(Register::RFLAGS, before ^ CF);
    }
}
impl HookManager<OwnedMemory> for FlipCarry {
    fn on_mem_write(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        assert_eq!(address, DATA);
        assert_eq!(data, self.expected.to_le_bytes());
        self.writes += 1;
        if self.at == ChangeAt::Write {
            self.flip(engine);
        }
        Ok(())
    }
    fn on_prot_fault(
        &mut self,
        engine: &mut Engine<OwnedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        assert_eq!(self.at as u8, ChangeAt::ProtectionRepair as u8);
        assert_eq!((kind, address, size), (AccessKind::Write, DATA, 8));
        self.repairs += 1;
        self.flip(engine);
        engine
            .memory
            .protect(DATA, PAGE, Permission::READ | Permission::WRITE)?;
        Ok(FaultOutcome::Handled)
    }
}
fn case(increment: bool, at: ChangeAt, initial_cf: bool) {
    let (bytes, initial, expected, arithmetic_without_cf): (&[u8], u64, u64, u64) = if increment {
        (
            &[0x48, 0xff, 0x07],
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            0x0894,
        )
    } else {
        (
            &[0x48, 0xff, 0x0f],
            0x8000_0000_0000_0000,
            0x7fff_ffff_ffff_ffff,
            0x0814,
        )
    };
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, PAGE, Permission::ALL).unwrap();
    engine.memory.write(CODE, bytes).unwrap();
    engine
        .memory
        .map(DATA, PAGE, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write(DATA, &initial.to_le_bytes()).unwrap();
    if at == ChangeAt::ProtectionRepair {
        engine.memory.protect(DATA, PAGE, Permission::READ).unwrap();
    }
    engine.reg_write(Register::RDI, DATA);
    engine.reg_write(
        Register::RFLAGS,
        0x0202 | DF | 0x0040 | u64::from(initial_cf),
    );
    let mut hooks = FlipCarry {
        at,
        initial_cf,
        writes: 0,
        repairs: 0,
        expected,
    };
    engine
        .emu_start_with_hooks(CODE, CODE + bytes.len() as u64, 0, 1, &mut hooks)
        .unwrap();
    assert_eq!(
        engine.memory.read_u64(DATA).unwrap(),
        expected,
        "result must commit"
    );
    assert_eq!(hooks.writes, 1, "exactly one logical write callback");
    assert_eq!(hooks.repairs, usize::from(at == ChangeAt::ProtectionRepair));
    let flags = engine.reg_read(Register::RFLAGS);
    assert_eq!(
        flags & !CF & STATUS,
        arithmetic_without_cf | DF,
        "other arithmetic flags must commit normally"
    );
    assert_eq!(
        flags & CF != 0,
        !initial_cf,
        "INC/DEC must not overwrite callback-owned CF"
    );
}
macro_rules! carry_case {
    ($name:ident, $inc:expr, $at:ident, $cf:expr) => {
        #[test]
        fn $name() {
            case($inc, ChangeAt::$at, $cf);
        }
    };
}
carry_case!(inc_preserves_write_callback_cf_set, true, Write, false);
carry_case!(inc_preserves_write_callback_cf_clear, true, Write, true);
carry_case!(dec_preserves_write_callback_cf_set, false, Write, false);
carry_case!(dec_preserves_write_callback_cf_clear, false, Write, true);
carry_case!(
    inc_preserves_repair_callback_cf_set,
    true,
    ProtectionRepair,
    false
);
carry_case!(
    inc_preserves_repair_callback_cf_clear,
    true,
    ProtectionRepair,
    true
);
carry_case!(
    dec_preserves_repair_callback_cf_set,
    false,
    ProtectionRepair,
    false
);
carry_case!(
    dec_preserves_repair_callback_cf_clear,
    false,
    ProtectionRepair,
    true
);
