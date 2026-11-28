use std::arch::asm;

fn current() -> u32 {
    let mut word = 0u32;
    // SAFETY: SSE2 is baseline; the slot is writable and holds one u32.
    unsafe {
        asm!("stmxcsr [{slot}]", slot=in(reg)&mut word, options(nostack,preserves_flags));
    }
    word
}

fn install_status(word: u32) {
    // All call sites preserve the controls checked on entry; only sticky
    // status may differ. No unsupported control setting crosses Rust code.
    unsafe {
        asm!("ldmxcsr [{slot}]", slot=in(reg)&word, options(nostack,preserves_flags));
    }
}

/// Tests may seed sticky flags; foreign rounding, DAZ or FTZ belongs in the
/// native caller, protected by its scope before the first call into Rust.
pub(super) fn with_host_status<T>(sticky: u32, run: impl FnOnce() -> T) -> (T, u32) {
    let old = current();
    assert_eq!(old & !0x3f, 0x1f80);
    assert_eq!(sticky & !0x3f, 0);
    struct Restore(u32);
    impl Drop for Restore {
        fn drop(&mut self) {
            install_status(self.0);
        }
    }
    let saved = Restore(old);
    install_status((old & !0x3f) | sticky);
    let result = run();
    let after = current();
    drop(saved);
    (result, after)
}
