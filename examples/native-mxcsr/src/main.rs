use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

unsafe extern "C" {
    fn native_probe(call: extern "C" fn(u32, i32) -> i32) -> i32;
}

// This callback is entered only with the default SSE controls. No panic or
// C++ exception may cross the ABI. 23 is the fixture's ordinary error return.
extern "C" fn guest(guest_rc: u32, error_path: i32) -> i32 {
    std::panic::catch_unwind(|| {
        let mut e = Engine::new(EngineMode::Mode64);
        let pc = 0x1000;
        e.memory.map(pc, 0x1000, Permission::ALL).unwrap();
        e.memory.write(pc, &[0xf2, 0x0f, 0x5e, 0xc1]).unwrap(); // divsd xmm0,xmm1
        e.xmm_write(Register::XMM0, u128::from(1.0f64.to_bits()));
        e.xmm_write(Register::XMM1, u128::from(3.0f64.to_bits()));
        let mode = 0x1f80 | (guest_rc << 13);
        e.cpu.mxcsr = mode;
        if e.emu_start(pc, pc + 4, 0, 1).is_err()
            || e.xmm_read(Register::XMM0) != 0x3fd5_5555_5555_5555 + u128::from(guest_rc == 2)
            || e.cpu.mxcsr != (mode | 0x20)
        {
            return -1;
        }
        if error_path != 0 {
            return if e.emu_start(0x4000, 0x4001, 0, 1).is_err() {
                23
            } else {
                -2
            };
        }
        0
    })
    .unwrap_or(-3)
}

fn main() {
    // SAFETY: statically linked native_probe calls this non-unwinding
    // callback synchronously and restores its thread's original MXCSR.
    assert_eq!(unsafe { native_probe(guest) }, 0, "native MXCSR boundary");
}
