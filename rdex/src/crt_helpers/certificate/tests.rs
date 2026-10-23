//! Task R22 S0b: the role certificates on bodies written here, each the
//! role's algorithm in this file's own instructions (never a CRT's bytes),
//! and on lookalikes that must be refused or refuted.

use iced_x86::code_asm::*;

use super::*;
use crate::crt_helpers::{CrtHelperOptions, certify_at};
use crate::function_map::test_image::{self, CODE, RDATA};
use crate::pe_exception::HandlerKind;
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, ImportNote, PeImport};

const BASE64: u64 = 0x1_4000_0000;
const BASE32: u64 = 0x1000_0000;
/// The `.rdata` page: the load config at its start, the cookie at
/// `COOKIE_RVA`, one IAT slot at `IAT_RVA`.
const COOKIE_RVA: u32 = 0x2100;
const IAT_RVA: u32 = 0x2200;
/// Each body is assembled at `0x1000 + 0x100 * slot`.
fn rva(slot: u32) -> u32 {
    0x1000 + 0x100 * slot
}

fn base(wide: bool) -> u64 {
    if wide { BASE64 } else { BASE32 }
}

type Body = Box<dyn Fn(&mut CodeAssembler, bool) -> Result<(), IcedError>>;

/// An image holding `bodies` at their slots, a load config naming the
/// cookie at `COOKIE_RVA` with `cookie` as its initial word.
fn image(wide: bool, bodies: &[Body], cookie: u64) -> PeImage {
    let mut text = vec![0xCCu8; 0x100 * bodies.len().max(1)];
    for (slot, body) in bodies.iter().enumerate() {
        let mut a = CodeAssembler::new(if wide { 64 } else { 32 }).expect("bitness");
        body(&mut a, wide).expect("the body assembles");
        let at = base(wide) + u64::from(rva(slot as u32));
        let bytes = a.assemble(at).expect("the body encodes");
        assert!(bytes.len() <= 0x100, "a body fits its slot");
        text[0x100 * slot..0x100 * slot + bytes.len()].copy_from_slice(&bytes);
    }
    let mut rdata = vec![0u8; 0x300];
    let cookie_va = base(wide) + u64::from(COOKIE_RVA);
    if wide {
        rdata[0..4].copy_from_slice(&0x60u32.to_le_bytes());
        rdata[0x58..0x60].copy_from_slice(&cookie_va.to_le_bytes());
        rdata[0x100..0x108].copy_from_slice(&cookie.to_le_bytes());
    } else {
        rdata[0..4].copy_from_slice(&0x48u32.to_le_bytes());
        rdata[0x3C..0x40].copy_from_slice(&(cookie_va as u32).to_le_bytes());
        rdata[0x100..0x104].copy_from_slice(&(cookie as u32).to_le_bytes());
    }
    let size = if wide { 0x60 } else { 0x48 };
    test_image::build(
        wide,
        &[
            (".text", 0x1000, CODE, text),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[(10, 0x2000, size)],
        0x1000,
    )
}

fn import(function: &str) -> Vec<PeImport> {
    vec![PeImport {
        library: "KERNEL32.dll".to_string(),
        name: ImportName::Named(function.to_string()),
        iat_rva: IAT_RVA,
    }]
}

fn certify(
    image: &PeImage,
    imports: &[PeImport],
    slot: u32,
    kind: CrtHelperKind,
) -> CertificateOutcome {
    let parsed = ParsedImage::new(image).with_imports(imports.to_vec(), Vec::<ImportNote>::new());
    certify_at(&parsed, rva(slot), kind, &CrtHelperOptions::new()).expect("not cancelled")
}

fn observed(outcome: &CertificateOutcome) -> (HelperAbi, Vec<CertificateRun>) {
    match outcome {
        CertificateOutcome::Certified {
            effect: Effect::Observed { abi, runs },
            ..
        } => (abi.clone(), runs.clone()),
        other => panic!("certified with an observed effect: {other:#?}"),
    }
}

fn refusal(outcome: &CertificateOutcome) -> CertificateRefusal {
    match outcome {
        CertificateOutcome::Refused { refusal } => refusal.clone(),
        other => panic!("refused: {other:#?}"),
    }
}

fn refuted(outcome: &CertificateOutcome) -> String {
    match outcome {
        CertificateOutcome::Certified {
            effect: Effect::Refuted { why, .. },
            ..
        } => why.clone(),
        other => panic!("certified with a refuted effect: {other:#?}"),
    }
}

// ----- the bodies -----

/// `mov r11, gs:[10h]` (StackLimit).
const STACK_LIMIT_64: [u8; 9] = [0x65, 0x4C, 0x8B, 0x1C, 0x25, 0x10, 0, 0, 0];

/// x64 balanced probe: from the stack limit down to the size's end, page
/// by page; every register kept (`r11`, its scratch, saved).
fn probe64() -> Body {
    Box::new(|a, _| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(r11)?;
        a.push(rcx)?;
        a.lea(rcx, ptr(rsp + 24))?;
        a.sub(rcx, rax)?;
        a.db(&STACK_LIMIT_64)?;
        a.set_label(&mut top)?;
        a.cmp(rcx, r11)?;
        a.jae(done)?;
        a.sub(r11, 0x1000)?;
        a.test(byte_ptr(r11), al)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.pop(rcx)?;
        a.pop(r11)?;
        a.ret()
    })
}

/// `probe64` without saving its scratch: `r11` changed, which the x64
/// convention allows and the contract (fixed from the observed bodies,
/// which all keep it) does not.
fn probe64_clobbering_r11() -> Body {
    Box::new(|a, _| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(rcx)?;
        a.lea(rcx, ptr(rsp + 16))?;
        a.sub(rcx, rax)?;
        a.db(&STACK_LIMIT_64)?;
        a.set_label(&mut top)?;
        a.cmp(rcx, r11)?;
        a.jae(done)?;
        a.sub(r11, 0x1000)?;
        a.test(byte_ptr(r11), al)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.pop(rcx)?;
        a.ret()
    })
}

/// `probe64`, then `xor ebx, ebx`: the role, outside its contract.
fn probe64_clobbering_rbx() -> Body {
    Box::new(|a, _| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(rcx)?;
        a.lea(rcx, ptr(rsp + 16))?;
        a.sub(rcx, rax)?;
        a.db(&STACK_LIMIT_64)?;
        a.set_label(&mut top)?;
        a.cmp(rcx, r11)?;
        a.jae(done)?;
        a.sub(r11, 0x1000)?;
        a.test(byte_ptr(r11), al)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.pop(rcx)?;
        a.xor(ebx, ebx)?;
        a.ret()
    })
}

/// A probe that touches one page more than the size asks.
fn probe64_one_page_too_deep() -> Body {
    Box::new(|a, _| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(rcx)?;
        a.lea(rcx, ptr(rsp + 16))?;
        a.sub(rcx, rax)?;
        a.sub(rcx, 0x1000)?;
        a.db(&STACK_LIMIT_64)?;
        a.set_label(&mut top)?;
        a.cmp(rcx, r11)?;
        a.jae(done)?;
        a.sub(r11, 0x1000)?;
        a.test(byte_ptr(r11), al)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.pop(rcx)?;
        a.ret()
    })
}

/// A probe that touches the pages from the size's end upwards.
fn probe64_ascending() -> Body {
    Box::new(|a, _| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(rcx)?;
        a.lea(rcx, ptr(rsp + 16))?;
        a.sub(rcx, rax)?;
        a.and(rcx, -0x1000)?;
        a.db(&STACK_LIMIT_64)?;
        a.set_label(&mut top)?;
        a.cmp(rcx, r11)?;
        a.jae(done)?;
        a.test(byte_ptr(rcx), al)?;
        a.add(rcx, 0x1000)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.pop(rcx)?;
        a.ret()
    })
}

fn ret_only() -> Body {
    Box::new(|a, _| a.ret())
}

/// x86 balanced probe (the `___chkstk_ms` algorithm in this file's words):
/// every page from the entry's down to the size's end, every register kept.
fn probe32() -> Body {
    Box::new(|a, _| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(ecx)?;
        a.push(eax)?;
        a.lea(ecx, ptr(esp + 12))?;
        a.sub(ecx, eax)?;
        a.mov(eax, esp)?;
        a.and(eax, 0xFFFF_F000u32 as i32)?;
        a.set_label(&mut top)?;
        a.cmp(eax, ecx)?;
        a.jbe(done)?;
        a.sub(eax, 0x1000)?;
        a.test(dword_ptr(eax), eax)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.pop(eax)?;
        a.pop(ecx)?;
        a.ret()
    })
}

/// x86 alloca probe: probes to the new frame's return slot, moves the
/// return address there, returns with `esp` down by `eax`; `eax` scratch.
fn alloca32() -> Body {
    Box::new(|a, _| {
        let mut top = a.create_label();
        let mut moved = a.create_label();
        a.push(ecx)?;
        a.lea(ecx, ptr(esp + 8))?;
        a.sub(ecx, eax)?;
        a.sub(ecx, 4)?;
        a.mov(eax, esp)?;
        a.and(eax, 0xFFFF_F000u32 as i32)?;
        a.set_label(&mut top)?;
        a.cmp(eax, ecx)?;
        a.jbe(moved)?;
        a.sub(eax, 0x1000)?;
        a.test(dword_ptr(eax), eax)?;
        a.jmp(top)?;
        a.set_label(&mut moved)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(ecx), eax)?;
        a.mov(eax, ecx)?;
        a.pop(ecx)?;
        a.mov(esp, eax)?;
        a.ret()
    })
}

/// x86 aligning probe: rounds the new `esp` down to `align` by growing
/// `eax`, then goes to `alloca32` at slot `target`.
fn aligned32(align: i32, target: u32) -> Body {
    Box::new(move |a, _| {
        a.push(ecx)?;
        a.lea(ecx, ptr(esp + 8))?;
        a.sub(ecx, eax)?;
        a.and(ecx, align - 1)?;
        a.add(eax, ecx)?;
        a.pop(ecx)?;
        a.jmp(BASE32 + u64::from(rva(target)))
    })
}

/// x64 cookie check: equal returns; unequal goes to the report at `report`.
fn cookie64(report: u32) -> Body {
    Box::new(move |a, _| {
        let mut fail = a.create_label();
        a.push(rax)?;
        a.mov(rax, BASE64 + u64::from(COOKIE_RVA))?;
        a.cmp(rcx, qword_ptr(rax))?;
        a.pop(rax)?;
        a.jne(fail)?;
        a.ret()?;
        a.set_label(&mut fail)?;
        a.jmp(BASE64 + u64::from(rva(report)))
    })
}

/// x86 `__fastcall` cookie check.
fn cookie32(report: u32) -> Body {
    Box::new(move |a, _| {
        let mut fail = a.create_label();
        a.cmp(ecx, dword_ptr(BASE32 + u64::from(COOKIE_RVA)))?;
        a.jne(fail)?;
        a.ret()?;
        a.set_label(&mut fail)?;
        a.jmp(BASE32 + u64::from(rva(report)))
    })
}

/// A cookie "check" that always returns.
fn cookie_always_returns() -> Body {
    Box::new(|a, _| a.ret())
}

/// `cookie64` that also clears `rbx`.
fn cookie64_clobbering_rbx(report: u32) -> Body {
    Box::new(move |a, _| {
        let mut fail = a.create_label();
        a.push(rax)?;
        a.mov(rax, BASE64 + u64::from(COOKIE_RVA))?;
        a.cmp(rcx, qword_ptr(rax))?;
        a.pop(rax)?;
        a.jne(fail)?;
        a.xor(ebx, ebx)?;
        a.ret()?;
        a.set_label(&mut fail)?;
        a.jmp(BASE64 + u64::from(rva(report)))
    })
}

/// A report: `__fastfail(code)`.
fn fast_fail(code: i32) -> Body {
    Box::new(move |a, _| {
        a.mov(ecx, code)?;
        a.int(0x29)
    })
}

/// A report that asks `IsProcessorFeaturePresent(23)` first (x86).
fn feature_test32() -> Body {
    Box::new(|a, _| {
        a.push(23)?;
        a.call(dword_ptr(BASE32 + u64::from(IAT_RVA)))?;
        a.ret()
    })
}

// ----- the probes -----

#[test]
fn a_balanced_x64_probe_is_certified_with_what_its_runs_observed() {
    let image = image(true, &[probe64()], 0);
    let outcome = certify(&image, &[], 0, CrtHelperKind::StackProbe);
    let (abi, runs) = observed(&outcome);
    assert_eq!(abi.sp, SpEffect::Balanced);
    assert_eq!(abi.may_clobber, GprSet::EMPTY);
    assert_eq!(runs.len(), STACK_PROBE_SIZES.len());
    // 0x7000 from 0x200 below the top ends 0x7200 below it; the limit is
    // 16 KiB below the top: the pages 4 to 7 below the start's page.
    assert_eq!(runs[0].observed.pages_below, [4, 5, 6, 7]);
    assert!(runs[1].observed.pages_below.is_empty(), "0x10: no page");
    assert!(
        runs[2].observed.pages_below.is_empty(),
        "limit under the size: no page"
    );
    for run in runs {
        assert_eq!(run.observed.sp_delta, Some(0));
        assert_eq!(run.observed.clobbered, GprSet::EMPTY, "{run:#?}");
        assert_eq!(run.inputs.registers.len(), 15);
        assert!(
            run.encodings.iter().any(|e| e == "Mov_r64_rm64+seg"),
            "{:?}",
            run.encodings
        );
    }
}

#[test]
fn a_probe_that_changes_r11_is_the_role_with_a_refuted_effect() {
    let image = image(true, &[probe64_clobbering_r11()], 0);
    let why = refuted(&certify(&image, &[], 0, CrtHelperKind::StackProbe));
    assert!(why.contains("[\"r11\"]"), "{why}");
}

#[test]
fn the_probe_that_also_clears_rbx_is_the_role_with_a_refuted_effect() {
    let image = image(true, &[probe64_clobbering_rbx()], 0);
    let outcome = certify(&image, &[], 0, CrtHelperKind::StackProbe);
    let why = refuted(&outcome);
    assert!(why.contains("\"rbx\""), "{why}");
    let CertificateOutcome::Certified { effect, .. } = &outcome else {
        unreachable!()
    };
    assert_eq!(effect.usable_abi(), None, "a refuted effect carries no ABI");
}

/// `ret_only`'s opposite on the contract's last rule: an x86 balanced
/// probe that stores into the slot above its return address, the caller's
/// frame.
fn probe32_writing_the_callers_frame() -> Body {
    Box::new(|a, _| {
        let mut top = a.create_label();
        let mut done = a.create_label();
        a.push(ecx)?;
        a.push(eax)?;
        a.mov(dword_ptr(esp + 12), eax)?;
        a.lea(ecx, ptr(esp + 12))?;
        a.sub(ecx, eax)?;
        a.mov(eax, esp)?;
        a.and(eax, 0xFFFF_F000u32 as i32)?;
        a.set_label(&mut top)?;
        a.cmp(eax, ecx)?;
        a.jbe(done)?;
        a.sub(eax, 0x1000)?;
        a.test(dword_ptr(eax), eax)?;
        a.jmp(top)?;
        a.set_label(&mut done)?;
        a.pop(eax)?;
        a.pop(ecx)?;
        a.ret()
    })
}

#[test]
fn a_probe_that_writes_its_callers_frame_is_refuted() {
    let image = image(false, &[probe32_writing_the_callers_frame()], 0);
    let why = refuted(&certify(&image, &[], 0, CrtHelperKind::StackProbe));
    assert!(why.contains("the caller's frame"), "{why}");
}

#[test]
fn a_probe_that_probes_nothing_is_refused() {
    let image = image(true, &[ret_only()], 0);
    let refusal = refusal(&certify(&image, &[], 0, CrtHelperKind::StackProbe));
    assert_eq!(refusal.run, "size 0x7000");
    assert!(
        refusal.why.contains("never touched the stack page"),
        "{}",
        refusal.why
    );
}

#[test]
fn a_probe_one_page_too_deep_is_refused() {
    let image = image(true, &[probe64_one_page_too_deep()], 0);
    let refusal = refusal(&certify(&image, &[], 0, CrtHelperKind::StackProbe));
    assert!(
        refusal.why.contains("under the page the frame"),
        "{}",
        refusal.why
    );
}

#[test]
fn a_probe_in_ascending_order_is_refused() {
    let image = image(true, &[probe64_ascending()], 0);
    let refusal = refusal(&certify(&image, &[], 0, CrtHelperKind::StackProbe));
    assert!(
        refusal.why.contains("not in descending order"),
        "{}",
        refusal.why
    );
}

#[test]
fn an_x86_balanced_probe_runs_a_mebibyte_on_the_grown_stack() {
    let image = image(false, &[probe32()], 0);
    let outcome = certify(&image, &[], 0, CrtHelperKind::StackProbe);
    let (abi, runs) = observed(&outcome);
    assert_eq!(abi.may_clobber, GprSet::EMPTY);
    // Every page from the entry's down: 256 of them for 1 MiB.
    assert_eq!(runs[2].observed.pages_below.len(), 256);
    assert_eq!(runs[2].observed.clobbered, GprSet::EMPTY);
    assert_eq!(runs[0].inputs.registers.len(), 7);
}

#[test]
fn an_x86_alloca_probe_moves_the_stack_pointer_by_exactly_the_size() {
    let image = image(false, &[alloca32()], 0);
    let outcome = certify(&image, &[], 0, CrtHelperKind::AllocaProbe);
    let (abi, runs) = observed(&outcome);
    assert_eq!(
        abi.sp,
        SpEffect::DownByRegister {
            register: 0,
            align: None
        }
    );
    for (run, size) in runs.iter().zip(ALLOCA_PROBE_SIZES) {
        assert_eq!(run.observed.sp_delta, Some(-(size as i64)), "{size:#x}");
        assert!(run.observed.clobbered.is_subset(GprSet::RAX), "{run:#?}");
        assert!(!run.observed.caller_frame_written);
    }
    // ... and is no balanced probe.
    let refusal = refusal(&certify(&image, &[], 0, CrtHelperKind::StackProbe));
    assert!(
        refusal.why.contains("a balanced probe leaves it"),
        "{}",
        refusal.why
    );
}

#[test]
fn the_aligning_probes_are_told_apart_by_their_two_alignments() {
    let image = image(false, &[alloca32(), aligned32(16, 0), aligned32(8, 0)], 0);
    let sixteen = CrtHelperKind::AllocaProbeAligned { align: 16 };
    let eight = CrtHelperKind::AllocaProbeAligned { align: 8 };
    observed(&certify(&image, &[], 1, sixteen.clone()));
    observed(&certify(&image, &[], 2, eight.clone()));
    for (slot, kind, why) in [
        (1, eight.clone(), "multiple of 8"),
        (2, sixteen.clone(), "multiple of 16"),
        (0, sixteen, "multiple of 16"),
        (1, CrtHelperKind::AllocaProbe, "not down by the size"),
    ] {
        let refusal = refusal(&certify(&image, &[], slot, kind.clone()));
        assert!(
            refusal.why.contains(why),
            "{slot} as {kind}: {}",
            refusal.why
        );
    }
}

// ----- the cookie and the report -----

const K64: u64 = 0x0000_1234_5678_9ABC;

#[test]
fn the_x64_cookie_check_returns_on_a_match_and_transfers_to_the_report() {
    let image = image(true, &[cookie64(1), fast_fail(2)], K64);
    let outcome = certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie);
    let (abi, runs) = observed(&outcome);
    assert_eq!(
        abi.exit,
        HelperExit::ReturnsUnlessCookieMismatch {
            cookie_va: BASE64 + u64::from(COOKIE_RVA),
            on_mismatch: MismatchPath::TransfersTo {
                rva: rva(1),
                ending: RunEnding::FastFail { code: 2 }
            }
        }
    );
    assert_eq!(
        runs[0].inputs.cookie,
        Some((BASE64 + u64::from(COOKIE_RVA), K64, "image"))
    );
    assert_eq!(runs[0].observed.rcx_after, K64);
    assert_eq!(runs.len(), 3, "A, B and the recorded C");
    assert_eq!(
        runs[2].ending,
        RunEnding::Returned,
        "C: this check has no top-bits test"
    );
}

#[test]
fn a_cookie_with_its_top_bits_set_in_the_image_is_replaced_by_the_default() {
    let image = image(true, &[cookie64(1), fast_fail(2)], K64 | (0xFFFF << 48));
    let (_, runs) = observed(&certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie));
    assert_eq!(
        runs[0].inputs.cookie,
        Some((BASE64 + u64::from(COOKIE_RVA), DEFAULT_COOKIE_64, "default"))
    );
}

#[test]
fn the_x86_cookie_check_ends_at_the_feature_test_and_its_report_is_unresolved() {
    let image = image(false, &[cookie32(1), feature_test32()], 0xBB40_E64E);
    let imports = import("IsProcessorFeaturePresent");
    let (abi, runs) = observed(&certify(
        &image,
        &imports,
        0,
        CrtHelperKind::SecurityCheckCookie,
    ));
    let ending = RunEnding::Import {
        name: "KERNEL32.dll!IsProcessorFeaturePresent".to_string(),
        first_argument: 23,
    };
    assert_eq!(
        abi.exit,
        HelperExit::ReturnsUnlessCookieMismatch {
            cookie_va: BASE32 + u64::from(COOKIE_RVA),
            on_mismatch: MismatchPath::TransfersTo {
                rva: rva(1),
                ending
            }
        }
    );
    assert_eq!(runs.len(), 2, "no run C at x86");
    let (abi, _) = observed(&certify(
        &image,
        &imports,
        1,
        CrtHelperKind::ReportGsFailure,
    ));
    assert_eq!(
        abi.exit,
        HelperExit::Unresolved {
            reached: "KERNEL32.dll!IsProcessorFeaturePresent".to_string()
        }
    );
    // The same report with the import unknown to the sandbox: no ending.
    let refusal = refusal(&certify(&image, &[], 1, CrtHelperKind::ReportGsFailure));
    assert!(
        refusal.why.contains("not a listed ending"),
        "{}",
        refusal.why
    );
}

#[test]
fn a_cookie_check_that_always_returns_is_refused_on_the_mismatch() {
    let image = image(true, &[cookie_always_returns()], K64);
    let refusal = refusal(&certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie));
    assert_eq!(refusal.run, "cookie mismatches");
    assert!(refusal.why.contains("returned"), "{}", refusal.why);
}

#[test]
fn a_cookie_check_that_clears_rbx_is_refuted() {
    let image = image(true, &[cookie64_clobbering_rbx(1), fast_fail(2)], K64);
    let why = refuted(&certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie));
    assert!(
        why.contains("cookie matches") && why.contains("rbx"),
        "{why}"
    );
}

#[test]
fn a_report_that_fast_fails_with_code_2_does_not_return() {
    let image = image(true, &[fast_fail(2), fast_fail(7)], K64);
    let (abi, _) = observed(&certify(&image, &[], 0, CrtHelperKind::ReportGsFailure));
    assert_eq!(
        abi.exit,
        HelperExit::NoReturnObserved {
            ending: RunEnding::FastFail { code: 2 }
        }
    );
    let refusal = refusal(&certify(&image, &[], 1, CrtHelperKind::ReportGsFailure));
    assert!(
        refusal.why.contains("int 29h with code 7"),
        "{}",
        refusal.why
    );
}

#[test]
fn a_language_handler_is_not_run_and_a_cancelled_caller_is_told() {
    let image = image(true, &[ret_only()], 0);
    let outcome = certify(
        &image,
        &[],
        0,
        CrtHelperKind::GsHandlerCheck(HandlerKind::GsHandlerCheck),
    );
    assert!(
        matches!(outcome, CertificateOutcome::NotRun { .. }),
        "{outcome:?}"
    );
    let parsed = ParsedImage::new(&image);
    let options = CrtHelperOptions::new().with_cancel(std::sync::Arc::new(|| true));
    assert!(certify_at(&parsed, rva(0), CrtHelperKind::StackProbe, &options).is_err());
}
