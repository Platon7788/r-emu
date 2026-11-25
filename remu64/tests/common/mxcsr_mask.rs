/// A 512-byte `FXSAVE` image, aligned as the instruction requires.
#[repr(align(16))]
struct FxsaveImage([u8; 512]);

/// MXCSR_MASK as reported by the processor executing this test.
///
/// The field is zeroed before the save because of the rule in the SDM's
/// `FXSAVE` description: a processor that does not write the field leaves
/// whatever was there, and a resulting zero means "the default mask,
/// `0x0000_FFBF`". Handling that here rather than asserting it never happens
/// keeps the measurement honest on a part old enough to do it.
pub(super) fn host_mxcsr_mask() -> u32 {
    let mut image = FxsaveImage([0u8; 512]);
    // SAFETY: `fxsave64` writes exactly 512 bytes at the pointer it is given,
    // which is the whole of `image`, 16-byte aligned by `repr(align(16))`. It
    // reads no other memory, touches no stack and clobbers no register.
    unsafe {
        std::arch::asm!(
            "fxsave64 [{p}]",
            p = in(reg) image.0.as_mut_ptr(),
            options(nostack),
        );
    }
    let reported = u32::from_le_bytes(image.0[28..32].try_into().expect("four bytes"));
    if reported == 0 { 0x0000_FFBF } else { reported }
}
