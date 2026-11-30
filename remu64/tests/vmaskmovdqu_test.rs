use remu64::hooks::HookManager;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait};

#[derive(Default)]
struct Writes(Vec<(u64, Vec<u8>)>);
impl HookManager<OwnedMemory> for Writes {
    fn on_mem_write(
        &mut self,
        _: &mut Engine<OwnedMemory>,
        addr: u64,
        bytes: &[u8],
    ) -> remu64::Result<()> {
        self.0.push((addr, bytes.to_vec()));
        Ok(())
    }
}

const FILL: u8 = 0x5a;
fn samples() -> impl Iterator<Item = (u16, [u8; 16], [u8; 16])> {
    [0, 0xffff, 0xaaaa, 0x5555, 0x2492]
        .into_iter()
        .chain((0..16).map(|i| 1 << i))
        .map(|selection: u16| {
            let data = std::array::from_fn(|i| ((i as u8) * 13) | 1);
            let mask = std::array::from_fn(|i| {
                (if selection & (1 << i) != 0 { 0x80 } else { 0 }) | [0x00, 0x7f, 0x01, 0x3e][i % 4]
            });
            (selection, data, mask)
        })
}
fn reference(selection: u16, data: &[u8; 16]) -> [u8; 18] {
    let mut out = [FILL; 18];
    for i in 0..16 {
        if selection & (1 << i) != 0 {
            out[i + 1] = data[i];
        }
    }
    out
}

#[test]
fn implicit_address_masked_write_hooks_and_preserved_state() {
    let cases: &[(EngineMode, &[u8], u64, u64, u64)] = &[
        (EngineMode::Mode64, &[], 0x1_0001_3001, 0, 0x1_0001_3001),
        (EngineMode::Mode64, &[0x67], 0x1_0001_3001, 0, 0x13001),
        (EngineMode::Mode64, &[0x64], 0x3001, 0x10000, 0x13001),
        (EngineMode::Mode32, &[], 0x13001, 0, 0x13001),
        (EngineMode::Mode32, &[0x67], 0x13001, 0, 0x3001),
    ];
    for &(mode, prefix, di, fs, addr) in cases {
        let mut e: Engine<OwnedMemory> = Engine::new(mode);
        let mut code = prefix.to_vec();
        code.extend_from_slice(&[0xc5, 0xf9, 0xf7, 0xc1]);
        e.memory.map(0x1000, 4096, Permission::ALL).unwrap();
        e.memory
            .map(addr & !4095, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
        e.memory.write_code(0x1000, &code).unwrap();
        e.reg_write(Register::RDI, di);
        e.set_fs_base(fs);
        e.reg_write(Register::RFLAGS, 0x8d7);
        let flags = e.reg_read(Register::RFLAGS);
        let mxcsr = e.cpu.mxcsr;
        let end = 0x1000 + code.len() as u64;
        for (sel, data, mask) in samples() {
            let regs = [
                [u128::from_le_bytes(data), 0x87654321],
                [u128::from_le_bytes(mask), 0x12345678],
            ];
            e.cpu.try_write_ymm(Register::YMM0, regs[0]).unwrap();
            e.cpu.try_write_ymm(Register::YMM1, regs[1]).unwrap();
            e.memory.write(addr - 1, &[FILL; 18]).unwrap();
            let mut writes = Writes::default();
            e.emu_start_with_hooks(0x1000, end, 0, 1, &mut writes)
                .unwrap();
            let mut out = [0; 18];
            e.memory.read(addr - 1, &mut out).unwrap();
            assert_eq!(out, reference(sel, &data));
            let expected: Vec<_> = data
                .iter()
                .enumerate()
                .filter(|(i, _)| sel & (1 << i) != 0)
                .map(|(i, b)| (addr + i as u64, vec![*b]))
                .collect();
            assert_eq!(writes.0, expected);
            assert_eq!(e.reg_read(Register::RIP), end);
            assert_eq!(e.reg_read(Register::RDI), di);
            assert_eq!(e.reg_read(Register::RFLAGS), flags);
            assert_eq!(e.cpu.mxcsr, mxcsr);
            assert_eq!(e.cpu.try_read_ymm(Register::YMM0).unwrap(), regs[0]);
            assert_eq!(e.cpu.try_read_ymm(Register::YMM1).unwrap(), regs[1]);
        }
    }
}

// The host runs one fixed instruction on three local arrays; no guest code or guest pointer is used.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx")]
unsafe fn native_store(src: &[u8; 16], mask: &[u8; 16], out: &mut [u8; 18]) {
    macro_rules! store {($di:tt)=>{unsafe{
        std::arch::asm!("movdqu xmm0, [{src}]","movdqu xmm1, [{mask}]","vmaskmovdqu xmm0, xmm1","sfence",
        src=in(reg)src.as_ptr(),mask=in(reg)mask.as_ptr(),in($di)out.as_mut_ptr().add(1),out("xmm0") _,out("xmm1") _,options(nostack,preserves_flags));
    }}}
    #[cfg(target_arch = "x86_64")]
    store!("rdi");
    #[cfg(target_arch = "x86")]
    store!("edi");
}

#[test]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn fixed_host_store_agrees_with_byte_selection() {
    if !std::is_x86_feature_detected!("avx") {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref(),
            Ok("1"),
            "strict check requires AVX"
        );
        eprintln!("no AVX: host store not checked");
        return;
    }
    for (sel, data, mask) in samples() {
        let mut out = [FILL; 18];
        // SAFETY: AVX checked; the 16-byte store at offset one fits, and both source arrays are readable.
        unsafe { native_store(&data, &mask, &mut out) };
        assert_eq!(out, reference(sel, &data));
    }
}
#[test]
fn reserved_vex_fields_are_not_store_aliases() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for vex in [0xfdu8, 0xf1] {
            let mut e: Engine<OwnedMemory> = Engine::new(mode);
            e.memory.map(0x1000, 4096, Permission::ALL).unwrap();
            e.memory
                .write_code(0x1000, &[0xc5, vex, 0xf7, 0xc1])
                .unwrap();
            let mut writes = Writes::default();
            let result = e.emu_start_with_hooks(0x1000, 0x1004, 0, 1, &mut writes);
            assert!(
                matches!(
                    result,
                    Err(remu64::EmulatorError::InvalidInstruction(0x1000))
                ),
                "{mode:?} {vex:x}: {result:?}"
            );
            assert!(writes.0.is_empty());
        }
    }
}
