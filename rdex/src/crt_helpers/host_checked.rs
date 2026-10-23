//! The encodings a certificate run may execute that remu64's differential
//! oracle checks against the host (task R22 §3.5): what makes a run's
//! [`CertificateRun::uncovered`](super::CertificateRun::uncovered) empty.
//!
//! Each line is `(mode, iced_x86::Code, prefixes)`, as
//! `rdex/tests/crt_helpers_encodings.recorded` spells them. **This list is
//! not decided here.** remu64's census test
//! (`census_holds_the_crt_helper_encodings` in
//! `remu64/tests/differential/census.rs`) reads this file and holds it to
//! exactly the record's lines it finds covered in their mode or
//! twin-covered, both ways: a line it finds uncovered here is red, and so
//! is a covered line missing here. An encoding outside the list, including
//! one no run has executed before, is uncovered: the default is the
//! claim not made.

/// `(mode, iced_x86::Code, prefixes)`: `CODE64` or `CODE32`; the `Code`'s
/// name; `-`, or `f2`, `f3`, `seg` joined by commas.
pub(crate) const HOST_CHECKED: &[(&str, &str, &str)] = &[
    ("CODE32", "Add_r32_rm32", "-"),
    ("CODE32", "And_EAX_imm32", "-"),
    ("CODE32", "And_r32_rm32", "-"),
    ("CODE32", "And_rm32_imm8", "-"),
    ("CODE32", "Call_rm32", "-"),
    ("CODE32", "Cmp_EAX_imm32", "-"),
    ("CODE32", "Cmp_r32_rm32", "-"),
    ("CODE32", "Ja_rel8_32", "-"),
    ("CODE32", "Jb_rel8_32", "-"),
    ("CODE32", "Jmp_rel32_32", "-"),
    ("CODE32", "Jmp_rel8_32", "-"),
    ("CODE32", "Jmp_rm32", "-"),
    ("CODE32", "Jne_rel8_32", "-"),
    ("CODE32", "Lea_r32_m", "-"),
    ("CODE32", "Mov_moffs32_EAX", "-"),
    ("CODE32", "Mov_r32_imm32", "-"),
    ("CODE32", "Mov_r32_rm32", "-"),
    ("CODE32", "Mov_rm32_r32", "-"),
    ("CODE32", "Not_rm32", "-"),
    ("CODE32", "Or_r32_rm32", "-"),
    ("CODE32", "Or_rm32_imm8", "-"),
    ("CODE32", "Pop_r32", "-"),
    ("CODE32", "Push_r32", "-"),
    ("CODE32", "Pushd_imm8", "-"),
    ("CODE32", "Retnd", "-"),
    ("CODE32", "Retnd_imm16", "-"),
    ("CODE32", "Sbb_r32_rm32", "-"),
    ("CODE32", "Sub_EAX_imm32", "-"),
    ("CODE32", "Sub_r32_rm32", "-"),
    ("CODE32", "Sub_rm32_imm32", "-"),
    ("CODE32", "Sub_rm32_r32", "-"),
    ("CODE32", "Test_rm32_r32", "-"),
    ("CODE32", "Xchg_r32_EAX", "-"),
    ("CODE64", "Add_rm64_imm8", "-"),
    ("CODE64", "And_rm16_imm16", "-"),
    ("CODE64", "And_rm64_imm8", "-"),
    ("CODE64", "Call_rel32_64", "-"),
    ("CODE64", "Call_rm64", "-"),
    ("CODE64", "Cli", "-"),
    ("CODE64", "Cmovb_r64_rm64", "-"),
    ("CODE64", "Cmp_r64_rm64", "-"),
    ("CODE64", "Jae_rel8_64", "-"),
    ("CODE64", "Jb_rel8_64", "-"),
    ("CODE64", "Jmp_rel32_64", "-"),
    ("CODE64", "Jmp_rel8_64", "-"),
    ("CODE64", "Jmp_rm64", "-"),
    ("CODE64", "Jne_rel8_64", "-"),
    ("CODE64", "Lea_r64_m", "-"),
    ("CODE64", "Mov_r32_imm32", "-"),
    ("CODE64", "Mov_r64_rm64", "-"),
    ("CODE64", "Mov_rm64_imm32", "-"),
    ("CODE64", "Mov_rm64_r64", "-"),
    ("CODE64", "Mov_rm8_imm8", "-"),
    ("CODE64", "Pushfq", "-"),
    ("CODE64", "Retnq", "-"),
    ("CODE64", "Rol_rm64_imm8", "-"),
    ("CODE64", "Ror_rm64_imm8", "-"),
    ("CODE64", "Sub_r64_rm64", "-"),
    ("CODE64", "Sub_rm64_imm32", "-"),
    ("CODE64", "Sub_rm64_imm8", "-"),
    ("CODE64", "Test_rm16_imm16", "-"),
    ("CODE64", "Test_rm8_r8", "-"),
    ("CODE64", "Xor_r64_rm64", "-"),
];

/// Whether `encoding` (a run's spelling: the `Code`'s name, then `+f2`,
/// `+f3`, `+seg`) executed at a width is host-checked.
pub(crate) fn is_host_checked(wide: bool, encoding: &str) -> bool {
    let mode = if wide { "CODE64" } else { "CODE32" };
    let mut parts = encoding.split('+');
    let code = parts.next().unwrap_or_default();
    let prefixes: Vec<&str> = parts.collect();
    let prefixes = if prefixes.is_empty() {
        "-".to_string()
    } else {
        prefixes.join(",")
    };
    HOST_CHECKED
        .iter()
        .any(|&(m, c, p)| m == mode && c == code && p == prefixes)
}
