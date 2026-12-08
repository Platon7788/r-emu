//! The MMX view of the x87 registers, held to what the host showed
//! (`openspec/changes/mmx/proposal.md`, "Measured on the host"; task MMX 2.1).

use super::*;

/// `fninit; fld1; fldz`: TOP 6, R7 = 1.0, R6 = +0, the rest empty.
fn after_fld1_fldz() -> FpuState {
    let mut fpu = FpuState::default();
    fpu.push(F80::ONE);
    fpu.push(F80::ZERO);
    fpu
}

#[test]
fn an_mm_write_is_the_physical_registers_significand_under_all_ones() {
    let mut fpu = after_fld1_fldz();
    fpu.enter_mmx();
    fpu.mm_write(3, 0x1122_3344_5566_7788);
    let bytes = fpu.st_regs[3].to_bytes();
    assert_eq!(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        0x1122_3344_5566_7788
    );
    assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), 0xFFFF);
    assert_eq!(fpu.mm_read(3), 0x1122_3344_5566_7788);
    // Physical, not ST-relative: R7 still holds 1.0 and R6 the zero.
    assert_eq!(fpu.st_regs[7], F80::ONE);
    assert_eq!(fpu.st_regs[6], F80::ZERO);
}

#[test]
fn entering_mmx_sets_top_zero_and_derives_every_tag() {
    let mut fpu = after_fld1_fldz();
    assert_eq!(fpu.top, 6);
    fpu.enter_mmx();
    fpu.mm_write(3, 0x1122_3344_5566_7788);
    assert_eq!(fpu.top, 0);
    // The host's FNSTENV after `movq mm3, m64`: R3 special, R7 valid, the zeros zero.
    assert_eq!(fpu.tag_word, 0x1595);
    // A read alone transitions too: the same word with no write.
    let mut read_only = after_fld1_fldz();
    let _ = read_only.mm_read(1);
    read_only.enter_mmx();
    assert_eq!((read_only.top, read_only.tag_word), (0, 0x1555));
}

#[test]
fn emms_empties_every_tag_keeps_the_contents_and_zeroes_top() {
    let mut fpu = after_fld1_fldz();
    fpu.emms();
    assert_eq!((fpu.top, fpu.tag_word), (0, 0xFFFF));
    assert_eq!(fpu.st_regs[7], F80::ONE);
    let mut written = after_fld1_fldz();
    written.enter_mmx();
    written.mm_write(0, 0x1234);
    written.emms();
    assert_eq!((written.top, written.tag_word), (0, 0xFFFF));
    assert_eq!(written.mm_read(0), 0x1234);
}

#[test]
fn the_status_and_control_words_are_untouched() {
    let mut fpu = after_fld1_fldz();
    fpu.status_word = 0x0021;
    fpu.control_word = 0x027F;
    fpu.enter_mmx();
    fpu.mm_write(5, 7);
    fpu.emms();
    assert_eq!((fpu.status_word, fpu.control_word), (0x0021, 0x027F));
}
