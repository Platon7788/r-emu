//! Native call boundary for the six immutable arithmetic benchmark shapes.
//! No user-provided program, register pointer or arbitrary memory address is accepted.
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _};
use std::{cell::RefCell, ffi::c_void, ptr};

const BASE: u64 = 0x1000;
const PAGE: usize = 4096;
const REGS: [Register; 18] = {
    use Register::*;
    [
        RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15, RIP, RFLAGS,
    ]
};

struct Case {
    engine: Engine<OwnedMemory>,
    snapshot: Vec<u8>,
    count: usize,
    passes: u8,
}
thread_local! {
    static CASE: RefCell<Option<Case>> = const { RefCell::new(None) };
}

/// Order: ratios Hot/Straight/Cold, criterion Hot/Straight/Cold.
#[unsafe(no_mangle)]
pub extern "C" fn pair_prepare(id: usize) -> i32 {
    if id >= 6 {
        return 1;
    }
    let count = match id {
        0..=2 => 3_000_000,
        3..=4 => 100_000,
        _ => 1_000_000,
    };
    let (repeat, tail): (usize, &[u8]) = match id % 3 {
        0 => (1, &[0x48, 0xff, 0xc3, 0xeb, 0xf8]),
        1 => (1024, &[0xe9, 0xfb, 0xf3, 0xff, 0xff]),
        _ => (count, &[]),
    };
    let mut code = [0x48, 0xff, 0xc0].repeat(repeat);
    code.extend_from_slice(tail);
    let size = code.len().div_ceil(PAGE) * PAGE;
    let mut engine = Engine::new(EngineMode::Mode64);
    if engine.memory.map(BASE, size, Permission::ALL).is_err()
        || engine.memory.write(BASE, &code).is_err()
    {
        return 2;
    }
    CASE.with(|slot| {
        *slot.borrow_mut() = Some(Case {
            engine,
            snapshot: vec![0; size],
            count,
            passes: 0,
        })
    });
    0
}

/// Same native argument widths as uc_emu_start. The reserved handle must be null.
/// The only admitted calls are the recorded start from BASE with no deadline
/// and the exact fixed instruction count. No pointers are dereferenced.
#[unsafe(no_mangle)]
pub extern "C" fn pair_start(
    reserved: *mut c_void,
    begin: u64,
    until: u64,
    timeout: u64,
    count: usize,
) -> i32 {
    CASE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(c) = slot.as_mut() else { return 1 };
        if !reserved.is_null()
            || begin != BASE
            || until != 0
            || timeout != 0
            || count != c.count
            || c.passes >= 2
        {
            return 2;
        }
        if c.engine.emu_start(begin, until, timeout, count).is_err() {
            return 3;
        }
        c.passes += 1;
        0
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn pair_reg(index: usize) -> u64 {
    CASE.with(|slot| match (slot.borrow().as_ref(), REGS.get(index)) {
        (Some(c), Some(&reg)) => c.engine.reg_read(reg),
        _ => u64::MAX,
    })
}

/// Report the engine counter, not the number of requested slots.
#[unsafe(no_mangle)]
pub extern "C" fn pair_spent() -> u64 {
    CASE.with(|slot| match slot.borrow().as_ref() {
        None => u64::MAX,
        Some(c) => c
            .engine
            .budget_spent()
            .map_or(if c.passes == 0 { 0 } else { u64::MAX }, |spent| {
                spent.instructions
            }),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn pair_image_len() -> usize {
    CASE.with(|slot| slot.borrow().as_ref().map_or(0, |c| c.snapshot.len()))
}

/// Borrowed, read-only copy. The single-threaded caller must copy exactly
/// pair_image_len() bytes before another adapter call or before thread exit.
#[unsafe(no_mangle)]
pub extern "C" fn pair_image() -> *const u8 {
    CASE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(c) = slot.as_mut() else {
            return ptr::null();
        };
        if c.engine.memory.is_mapped(BASE - 1)
            || c.engine.memory.is_mapped(BASE + c.snapshot.len() as u64)
            || (0..c.snapshot.len()).step_by(PAGE).any(|i| {
                c.engine
                    .memory
                    .permissions(BASE + i as u64)
                    .map(|p| p.bits())
                    .ok()
                    != Some(Permission::ALL.bits())
            })
            || c.engine.memory.read(BASE, &mut c.snapshot).is_err()
        {
            return ptr::null();
        }
        c.snapshot.as_ptr()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn pair_release() {
    CASE.with(|slot| *slot.borrow_mut() = None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_fixed_native_starts_change_guest_state() {
        assert_ne!(pair_prepare(6), 0);
        assert_eq!(pair_prepare(3), 0); // criterion/Hot
        assert_eq!(pair_reg(0), 0);
        for (begin, until, timeout, count) in [
            (BASE + 1, 0, 0, 100_000),
            (BASE, 1, 0, 100_000),
            (BASE, 0, 1, 100_000),
            (BASE, 0, 0, 0),
            (BASE, 0, 0, 99_999),
        ] {
            assert_ne!(pair_start(ptr::null_mut(), begin, until, timeout, count), 0);
            assert_eq!(pair_reg(0), 0);
            assert_eq!(pair_reg(16), 0);
        }
        for pass in 1..=2 {
            assert_eq!(pair_start(ptr::null_mut(), BASE, 0, 0, 100_000), 0);
            assert_eq!(pair_spent(), 100_000 * pass);
            assert_eq!(pair_reg(0), 33_334 * pass);
            assert_eq!(pair_reg(1), 33_333 * pass);
            assert_eq!(pair_reg(16), BASE + 3);
            assert_eq!(pair_image_len(), PAGE);
            assert!(!pair_image().is_null());
        }
        assert_ne!(pair_start(ptr::null_mut(), BASE, 0, 0, 100_000), 0);
        assert_eq!(pair_reg(0), 66_668);
        pair_release();
        assert_eq!(pair_image_len(), 0);
        assert!(pair_image().is_null());
        assert_ne!(pair_start(ptr::null_mut(), BASE, 0, 0, 100_000), 0);
    }
}
