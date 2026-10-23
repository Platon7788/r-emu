//! Task R22 S0b: the role certificates on bodies written here, each the
//! role's algorithm in this file's own instructions (never a CRT's bytes),
//! and on lookalikes that must be refused or refuted.

use iced_x86::code_asm::*;

use super::*;
use crate::crt_helpers::{CrtHelperOptions, CrtHelpersPartialReason, HelperBody, certify_at};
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
    image_entered_at(wide, bodies, cookie, 0)
}

/// [`image`] whose entry point is the body at `entry` (a function start of
/// the map: an anchor's caller opens its prologue window there).
fn image_entered_at(wide: bool, bodies: &[Body], cookie: u64, entry: u32) -> PeImage {
    PeImage::load(&image_file(wide, bodies, cookie, entry, &[], &[])).expect("the test image loads")
}

/// [`image_entered_at`]'s file, with `extra` sections at `0x3000` and up
/// and `directories` beside the load config's (a fuzz seed's exports or
/// `.pdata`).
fn image_file(
    wide: bool,
    bodies: &[Body],
    cookie: u64,
    entry: u32,
    extra: &[test_image::Section<'_>],
    directories: &[(usize, u32, u32)],
) -> Vec<u8> {
    assert!(bodies.len() <= 16, "the bodies fit `.text` below `.rdata`");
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
    let mut sections = vec![
        (".text", 0x1000, CODE, text),
        (".rdata", 0x2000, RDATA, rdata),
    ];
    sections.extend(extra.iter().cloned());
    let mut all = vec![(10, 0x2000, size)];
    all.extend_from_slice(directories);
    test_image::build_file(wide, &sections, &all, rva(entry))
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
    alloca32_off_by(0)
}

/// [`alloca32`] that leaves `esp` `slack` bytes further down than the size
/// (up when negative): a probe one slot off.
fn alloca32_off_by(slack: i32) -> Body {
    Box::new(move |a, _| {
        let mut top = a.create_label();
        let mut moved = a.create_label();
        a.push(ecx)?;
        a.lea(ecx, ptr(esp + 8))?;
        a.sub(ecx, eax)?;
        a.sub(ecx, 4 + slack)?;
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

/// `jmp $`: a body the sandbox stops only by its step budget.
fn spins() -> Body {
    Box::new(|a, _| {
        let mut here = a.create_label();
        a.set_label(&mut here)?;
        a.jmp(here)
    })
}

#[test]
fn a_run_stopped_by_the_step_budget_is_a_typed_limit_and_pe0335() {
    let image = image(true, &[spins()], 0);
    let outcome = certify(&image, &[], 0, CrtHelperKind::StackProbe);
    let refusal = refusal(&outcome);
    assert!(
        matches!(
            refusal.runs.last().map(|r| &r.ending),
            Some(RunEnding::Limit {
                limit: RunLimit::Steps,
                ..
            })
        ),
        "{refusal:#?}"
    );
    assert_eq!(outcome.limit(), Some(RunLimit::Steps));
    let finding = outcome.finding("the body").expect("coded");
    assert_eq!(finding.code, "PE0335");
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

/// Fuzz finding (task R22 S4, `crt_helpers` run 2): a body run as an
/// aligning probe that returns with the stack pointer **above** where it
/// started. The refusal names the delta; it used to subtract past zero
/// while writing it (a panic in a debug build).
#[test]
fn an_aligning_probe_that_moves_the_stack_pointer_up_is_refused() {
    let up: Body = Box::new(|a, _| {
        a.pop(ecx)?;
        a.add(esp, 0x10)?;
        a.push(ecx)?;
        a.ret()
    });
    let image = image(false, &[up], 0);
    for align in [8, 16] {
        let refusal = refusal(&certify(
            &image,
            &[],
            0,
            CrtHelperKind::AllocaProbeAligned { align },
        ));
        assert!(
            refusal.why.contains("it moved the stack pointer by 0x10"),
            "{align}: {}",
            refusal.why
        );
    }
}

/// Mutation probe 3 (design §3.6): an alloca probe one slot off either way
/// is refused by its stack-pointer delta, not by its pages: a delta of the
/// size ± 4 is not the role.
#[test]
fn an_alloca_probe_one_slot_off_is_refused_by_its_stack_pointer() {
    for slack in [4, -4] {
        let image = image(false, &[alloca32_off_by(slack)], 0);
        let refusal = refusal(&certify(&image, &[], 0, CrtHelperKind::AllocaProbe));
        assert!(
            refusal.why.contains("moved the stack pointer by")
                && refusal.why.contains("not down by the size"),
            "{slack}: {}",
            refusal.why
        );
    }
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

/// The failure report a certified cookie check's mismatch went to: its
/// RVA, where the run stopped, and the report as judged.
fn mismatch(abi: &HelperAbi) -> (u32, RunEnding, FailureReport) {
    match &abi.exit {
        HelperExit::ReturnsUnlessCookieMismatch {
            on_mismatch:
                MismatchPath::TransfersTo {
                    rva,
                    ending,
                    report,
                },
            ..
        } => (*rva, ending.clone(), (**report).clone()),
        other => panic!("a mismatch that leaves for a report: {other:#?}"),
    }
}

fn mismatch_target(checker: u32) -> Identity {
    Identity {
        tier: Tier::Inferred,
        decided_by: IdentitySource::MismatchTarget {
            checker_rva: rva(checker),
        },
    }
}

#[test]
fn the_x64_cookie_check_returns_on_a_match_and_transfers_to_the_report() {
    let image = image(true, &[cookie64(1), fast_fail(2)], K64);
    let outcome = certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie);
    let (abi, runs) = observed(&outcome);
    let HelperExit::ReturnsUnlessCookieMismatch { cookie_va, .. } = abi.exit else {
        panic!("{abi:#?}")
    };
    assert_eq!(cookie_va, BASE64 + u64::from(COOKIE_RVA));
    let (to, ending, report) = mismatch(&abi);
    assert_eq!((to, &ending), (rva(1), &RunEnding::FastFail { code: 2 }));
    assert_eq!(report.identity, mismatch_target(0));
    let Effect::Observed {
        abi: report_abi,
        runs: report_runs,
    } = &report.effect
    else {
        panic!("the report reached a listed ending: observed, {report:#?}")
    };
    assert_eq!(
        report_abi.exit,
        HelperExit::NoReturnObserved {
            ending: RunEnding::FastFail { code: 2 }
        }
    );
    assert_eq!(report_runs[0].inputs.label, "cookie mismatches");
    // `int 29h` is exempt from the differential oracle (an interrupt hook).
    assert!(
        report_runs[0].uncovered.iter().any(|e| e == "Int_imm8"),
        "{:?}",
        report_runs[0].uncovered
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
    let (to, reached, report) = mismatch(&abi);
    assert_eq!((to, reached), (rva(1), ending));
    let Effect::Observed {
        abi: report_abi, ..
    } = &report.effect
    else {
        panic!("E2 is a listed ending: observed, {report:#?}")
    };
    assert_eq!(
        report_abi.exit,
        HelperExit::Unresolved {
            reached: "KERNEL32.dll!IsProcessorFeaturePresent".to_string()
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
    let outcome = certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie);
    let refusal = refusal(&outcome);
    assert_eq!(refusal.run, "cookie mismatches");
    assert!(
        refusal.why.contains("returned to the caller"),
        "{}",
        refusal.why
    );
    let finding = outcome.finding("the body").expect("a refusal is coded");
    assert_eq!(finding.code, "PE0332");
    assert_eq!(finding.severity, crate::diagnostics::Severity::Note);
}

/// A cookie "check" that compares the cookie with the global and returns
/// the answer: it reads the global, writes nothing, and returns on both
/// sides — the lookalike only the mismatch run tells apart.
fn cookie64_compares_and_returns() -> Body {
    Box::new(|a, _| {
        a.mov(rax, BASE64 + u64::from(COOKIE_RVA))?;
        a.cmp(rcx, qword_ptr(rax))?;
        a.setne(al)?;
        a.movzx(eax, al)?;
        a.ret()
    })
}

#[test]
fn a_cookie_compare_that_writes_nothing_is_refused_by_its_mismatch_run() {
    let image = image(true, &[cookie64_compares_and_returns()], K64);
    let refusal = refusal(&certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie));
    // Run A passed (it returned, balanced); run B refused it.
    assert_eq!(refusal.runs[0].ending, RunEnding::Returned);
    assert_eq!(refusal.run, "cookie mismatches");
    assert!(
        refusal.why.contains("returned to the caller"),
        "{}",
        refusal.why
    );
}

/// x86 report: `UnhandledExceptionFilter(0)`-style call through the IAT.
fn report_calls_import32() -> Body {
    Box::new(|a, _| {
        a.push(0)?;
        a.call(dword_ptr(BASE32 + u64::from(IAT_RVA)))?;
        a.ret()
    })
}

/// x64 report: saves `rcx` into the image's data (the cookie's page).
fn report_writes_image64() -> Body {
    Box::new(|a, _| {
        a.mov(rax, BASE64 + u64::from(COOKIE_RVA))?;
        a.mov(qword_ptr(rax + 8), rcx)?;
        a.int(0x29)
    })
}

#[test]
fn a_check_whose_report_calls_an_unlisted_import_is_certified_and_the_report_is_by_name() {
    let image = image(false, &[cookie32(1), report_calls_import32()], 0xBB40_E64E);
    let imports = import("UnhandledExceptionFilter");
    let (abi, _) = observed(&certify(
        &image,
        &imports,
        0,
        CrtHelperKind::SecurityCheckCookie,
    ));
    let (to, ending, report) = mismatch(&abi);
    assert_eq!(to, rva(1));
    assert_eq!(report.identity, mismatch_target(0));
    let Effect::ByName { abi: report_abi } = &report.effect else {
        panic!("an unlisted stop: by name, {report:#?}")
    };
    assert_eq!(
        report_abi.exit,
        HelperExit::Unresolved {
            reached: ending.to_string()
        }
    );
    assert!(
        ending
            .to_string()
            .contains("KERNEL32.dll!UnhandledExceptionFilter"),
        "{ending}"
    );
    // Alone, the same report is refused: nothing infers its identity.
    let refusal = refusal(&certify(
        &image,
        &imports,
        1,
        CrtHelperKind::ReportGsFailure,
    ));
    assert!(
        refusal.why.contains("not a listed ending"),
        "{}",
        refusal.why
    );
}

#[test]
fn a_check_whose_report_writes_the_image_is_certified_and_the_write_is_named() {
    let image = image(true, &[cookie64(1), report_writes_image64()], K64);
    let (abi, _) = observed(&certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie));
    let (_, ending, report) = mismatch(&abi);
    let RunEnding::Stopped(why) = &ending else {
        panic!("the write stops the run: {ending:?}")
    };
    assert!(why.contains("a write"), "{why}");
    let Effect::ByName { abi: report_abi } = &report.effect else {
        panic!("{report:#?}")
    };
    assert_eq!(
        report_abi.exit,
        HelperExit::Unresolved {
            reached: ending.to_string()
        }
    );
}

/// x64 cookie check whose mismatch arm calls `helper` and, when it comes
/// back, `then` (a `ret`, or a write to the image).
fn cookie64_calls_back(helper: u32, then_returns: bool) -> Body {
    Box::new(move |a, _| {
        let mut fail = a.create_label();
        a.mov(rax, BASE64 + u64::from(COOKIE_RVA))?;
        a.cmp(rcx, qword_ptr(rax))?;
        a.jne(fail)?;
        a.ret()?;
        a.set_label(&mut fail)?;
        a.call(BASE64 + u64::from(rva(helper)))?;
        if then_returns {
            a.ret()
        } else {
            a.mov(rax, BASE64 + u64::from(COOKIE_RVA))?;
            a.mov(qword_ptr(rax + 8), rcx)?;
            a.ret()
        }
    })
}

#[test]
fn a_mismatch_arm_whose_callee_comes_back_has_not_left_the_check() {
    for (then_returns, why) in [
        (true, "returned to the caller"),
        (false, "neither left the check"),
    ] {
        let image = image(
            true,
            &[cookie64_calls_back(1, then_returns), ret_only()],
            K64,
        );
        let refusal = refusal(&certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie));
        assert_eq!(refusal.run, "cookie mismatches");
        assert!(refusal.why.contains(why), "{then_returns}: {}", refusal.why);
    }
}

/// x64 `if (c != __security_cookie) for (;;);`: the mismatch arm is
/// `jmp $` inside the body (review I1's lookalike).
fn cookie64_spins() -> Body {
    Box::new(|a, _| {
        let mut fail = a.create_label();
        a.mov(rax, BASE64 + u64::from(COOKIE_RVA))?;
        a.cmp(rcx, qword_ptr(rax))?;
        a.jne(fail)?;
        a.ret()?;
        a.set_label(&mut fail)?;
        a.jmp(fail)
    })
}

/// x64 check whose mismatch arm jumps back into the body, to a `jmp` to
/// the report: the first unconditional transfer is inside the check.
fn cookie64_jumps_back(report: u32) -> Body {
    Box::new(move |a, _| {
        let mut fail = a.create_label();
        let mut back = a.create_label();
        a.push(rax)?;
        a.mov(rax, BASE64 + u64::from(COOKIE_RVA))?;
        a.cmp(rcx, qword_ptr(rax))?;
        a.pop(rax)?;
        a.jne(fail)?;
        a.ret()?;
        a.set_label(&mut back)?;
        a.jmp(BASE64 + u64::from(rva(report)))?;
        a.set_label(&mut fail)?;
        a.jmp(back)
    })
}

#[test]
fn a_mismatch_arm_that_spins_inside_the_check_certifies_nothing() {
    let image = image(true, &[cookie64_spins()], K64);
    let outcome = certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie);
    let refusal = refusal(&outcome);
    assert_eq!(refusal.run, "cookie mismatches");
    assert_eq!(outcome.limit(), Some(RunLimit::Steps), "{refusal:#?}");
    assert_eq!(outcome.finding("the body").map(|f| f.code), Some("PE0335"));
}

#[test]
fn a_mismatch_run_its_report_spends_the_step_budget_in_certifies_nothing() {
    let image = image(true, &[cookie64(1), spins()], K64);
    let outcome = certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie);
    let refusal = refusal(&outcome);
    assert_eq!(refusal.run, "cookie mismatches");
    assert_eq!(outcome.limit(), Some(RunLimit::Steps), "{refusal:#?}");
}

#[test]
fn a_jump_inside_the_check_is_not_where_it_leaves() {
    let image = image(true, &[cookie64_jumps_back(1), fast_fail(2)], K64);
    let (abi, _) = observed(&certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie));
    let (to, ending, _) = mismatch(&abi);
    assert_eq!(to, rva(1), "the report, not the body's own `jmp`");
    assert_eq!(ending, RunEnding::FastFail { code: 2 });
}

/// x86 check whose mismatch arm jumps forward to its own cold code past
/// everything the runs executed, which fast-fails (review N3's residual).
fn cookie32_with_cold_code() -> Body {
    Box::new(|a, _| {
        let mut fail = a.create_label();
        let mut cold = a.create_label();
        a.cmp(ecx, dword_ptr(BASE32 + u64::from(COOKIE_RVA)))?;
        a.jne(fail)?;
        a.ret()?;
        a.set_label(&mut fail)?;
        a.jmp(cold)?;
        for _ in 0..8 {
            a.int3()?;
        }
        a.set_label(&mut cold)?;
        a.mov(ecx, 2)?;
        a.int(0x29)
    })
}

/// Review N3, pinned as it stands: on x86 (no `.pdata`) a check's own
/// cold code past everything executed cannot be told from a report by the
/// extent rule, so it is named as the report (`TransfersTo` it, judged by
/// the run). Requiring the target to be a function-map start was measured
/// and not adopted (x86 `__report_gsfailure` is no map start); see
/// `answer.rs`.
#[test]
fn an_x86_check_leaving_for_its_own_cold_code_names_that_code_as_its_report() {
    let image = image(false, &[cookie32_with_cold_code()], 0xBB40_E64E);
    let (abi, _) = observed(&certify(&image, &[], 0, CrtHelperKind::SecurityCheckCookie));
    let (to, ending, report) = mismatch(&abi);
    // `cmp` (6) + `jne` (2) + `ret` (1) + `jmp` (2) + eight `int3`.
    assert_eq!(to, rva(0) + 6 + 2 + 1 + 2 + 8);
    assert_eq!(ending, RunEnding::FastFail { code: 2 });
    assert_eq!(report.identity, mismatch_target(0));
}

#[test]
fn a_refuted_effect_is_coded_name_disagrees() {
    let clobbering = image(true, &[probe64_clobbering_rbx()], 0);
    let outcome = certify(&clobbering, &[], 0, CrtHelperKind::StackProbe);
    let finding = outcome
        .finding("the body")
        .expect("a refuted effect is coded");
    assert_eq!(finding.code, "PE0333");
    assert_eq!(finding.severity, crate::diagnostics::Severity::Degraded);
    assert!(finding.message.contains("rbx"), "{}", finding.message);
    let keeping = image(true, &[probe64()], 0);
    let outcome = certify(&keeping, &[], 0, CrtHelperKind::StackProbe);
    assert_eq!(outcome.finding("the body"), None);
}

/// x86 aligning probe that rounds `eax` up as `aligned32` does and then
/// tail-jumps through the IAT (SysWOW64 kernelbase's shape); `call_it`
/// calls through the IAT instead.
fn aligned32_through_import(align: i32, call_it: bool) -> Body {
    Box::new(move |a, _| {
        a.push(ecx)?;
        a.lea(ecx, ptr(esp + 8))?;
        a.sub(ecx, eax)?;
        a.and(ecx, align - 1)?;
        a.add(eax, ecx)?;
        a.pop(ecx)?;
        if call_it {
            a.call(dword_ptr(BASE32 + u64::from(IAT_RVA)))?;
            a.ret()
        } else {
            a.jmp(dword_ptr(BASE32 + u64::from(IAT_RVA)))
        }
    })
}

/// Tail-jumps through the IAT for a size of 0x3000, returns otherwise.
fn tail_jumps_on_one_size() -> Body {
    Box::new(|a, _| {
        let mut other = a.create_label();
        a.cmp(eax, 0x3000)?;
        a.jne(other)?;
        a.jmp(dword_ptr(BASE32 + u64::from(IAT_RVA)))?;
        a.set_label(&mut other)?;
        a.ret()
    })
}

#[test]
fn a_probe_that_tail_jumps_through_an_import_is_inferred_by_name() {
    let image = image(
        false,
        &[
            aligned32_through_import(16, false),
            aligned32_through_import(16, true),
            tail_jumps_on_one_size(),
        ],
        0,
    );
    let imports = vec![PeImport {
        library: "ntdll.dll".to_string(),
        name: ImportName::Named("_alloca_probe".to_string()),
        iat_rva: IAT_RVA,
    }];
    let kind = CrtHelperKind::AllocaProbeAligned { align: 16 };
    match certify(&image, &imports, 0, kind.clone()) {
        CertificateOutcome::Inferred {
            kind: inferred,
            effect: Effect::ByName { abi },
            reached,
            runs,
        } => {
            assert_eq!(inferred, kind);
            assert_eq!(reached, "ntdll.dll!_alloca_probe");
            assert_eq!(
                abi.exit,
                HelperExit::TransfersToImport {
                    import: reached.clone()
                }
            );
            assert_eq!(runs.len(), ALIGNED_PROBE_RUNS.len());
        }
        other => panic!("inferred by name: {other:#?}"),
    }
    // A call through the import is no tail jump: the run did not return.
    let refused = refusal(&certify(&image, &imports, 1, kind.clone()));
    assert!(refused.why.contains("did not return"), "{}", refused.why);
    // Leaving through the import on one run and returning on another.
    let refused = refusal(&certify(&image, &imports, 2, kind));
    assert!(
        refused.why.contains("the first run left by a tail jmp"),
        "{}",
        refused.why
    );
}

/// x86 wrapper: `mov ecx, eax; jmp [IAT]` (review C1): `esp` unchanged at
/// the jump, `ecx` changed.
fn wrapper_moving_ecx() -> Body {
    Box::new(|a, _| {
        a.mov(ecx, eax)?;
        a.jmp(dword_ptr(BASE32 + u64::from(IAT_RVA)))
    })
}

/// x86 wrapper: `mov edi, edi; jmp [IAT]`: a pure stub that is no `jmp
/// [IAT]` of its own.
fn wrapper_pure() -> Body {
    Box::new(|a, _| {
        a.mov(edi, edi)?;
        a.jmp(dword_ptr(BASE32 + u64::from(IAT_RVA)))
    })
}

fn one_import(library: &str, function: &str) -> Vec<PeImport> {
    vec![PeImport {
        library: library.to_string(),
        name: ImportName::Named(function.to_string()),
        iat_rva: IAT_RVA,
    }]
}

#[test]
fn a_tail_jump_is_judged_by_what_the_role_promises_at_the_jump() {
    let image = image(
        false,
        &[
            aligned32_through_import(8, false),
            wrapper_moving_ecx(),
            aligned32_through_import(16, false),
        ],
        0,
    );
    let imports = one_import("ntdll.dll", "_alloca_probe");
    // Rounds `eax` for 8: not 16 at the jump (SysWOW64 kernelbase's
    // `_alloca_probe_8` certified as the 16 role).
    let refused = refusal(&certify(
        &image,
        &imports,
        0,
        CrtHelperKind::AllocaProbeAligned { align: 16 },
    ));
    assert!(
        refused.why.contains("at the tail jump") && refused.why.contains("multiple of 16"),
        "{}",
        refused.why
    );
    // ... and is the 8 role at the jump.
    assert!(matches!(
        certify(
            &image,
            &imports,
            0,
            CrtHelperKind::AllocaProbeAligned { align: 8 }
        ),
        CertificateOutcome::Inferred { .. }
    ));
    // Changes `ecx` before the jump: no pure stub, whatever the import.
    let refused = refusal(&certify(&image, &imports, 1, CrtHelperKind::AllocaProbe));
    assert!(
        refused.why.contains("before the tail jump") && refused.why.contains("ecx"),
        "{}",
        refused.why
    );
    // The plain role at a body that rounds `eax`: the size is not passed on.
    let refused = refusal(&certify(&image, &imports, 2, CrtHelperKind::AllocaProbe));
    assert!(refused.why.contains("at the tail jump"), "{}", refused.why);
}

/// `crt_helpers` over `image` with `imports`, no names but the import
/// directory's (the blind pass's environment).
fn answer_with_imports(image: &PeImage, imports: &[PeImport]) -> crate::crt_helpers::CrtHelpers {
    let parsed = ParsedImage::new(image).with_imports(imports.to_vec(), Vec::<ImportNote>::new());
    let map = crate::function_map::FunctionMap::of_parsed(&parsed, None);
    let options = CrtHelperOptions::new().ignore_image_names(true);
    crate::crt_helpers::crt_helpers(&parsed, &map, &options).expect("not cancelled")
}

#[test]
fn an_anchored_tail_jump_to_an_import_of_no_role_is_a_candidate() {
    for (slot_body, imports, why) in [
        (
            wrapper_pure(),
            one_import("KERNEL32.dll", "HeapAlloc"),
            "maps to no role",
        ),
        (
            wrapper_moving_ecx(),
            one_import("KERNEL32.dll", "HeapAlloc"),
            "before the tail jump",
        ),
        // A role's name from a library that is no CRT or loader library
        // (ruling N2): the library is named.
        (
            wrapper_pure(),
            one_import("evil.dll", "_alloca_probe"),
            "evil.dll",
        ),
    ] {
        let image = image_entered_at(false, &[slot_body, calls_with_size32(0x2000, 0)], 0, 1);
        let got = answer_with_imports(&image, &imports);
        assert!(got.helpers.is_empty(), "{why}: {:?}", got.helpers);
        assert_eq!(got.candidates.len(), 1, "{why}");
        let candidate = &got.candidates[0];
        assert_eq!(
            candidate.refusal.code,
            crate::diagnostics::CRT_HELPER_CANDIDATE_REFUSED
        );
        assert!(
            got.diagnostics
                .by_code(crate::diagnostics::CRT_HELPER_CANDIDATE_REFUSED)
                .iter()
                .any(|f| f.message.contains(why)),
            "{why}: {:?}",
            got.diagnostics
        );
    }
}

#[test]
fn an_anchored_tail_jump_to_an_import_of_its_own_role_is_inferred() {
    let image = image_entered_at(false, &[wrapper_pure(), calls_with_size32(0x2000, 0)], 0, 1);
    let got = answer_with_imports(&image, &one_import("ntdll.dll", "_alloca_probe"));
    let helper = got.at(rva(0)).expect("inferred through the import");
    assert_eq!(helper.kind, CrtHelperKind::AllocaProbe);
    match &helper.effect {
        Effect::ByName { abi } => assert_eq!(
            abi.exit,
            HelperExit::TransfersToImport {
                import: "ntdll.dll!_alloca_probe".to_string()
            }
        ),
        other => panic!("{other:?}"),
    }
}

/// Ruling N1: an aligning stub that rounds the size and hands it on to the
/// plain probe's import (SysWOW64 kernelbase's `_alloca_probe_16` reaching
/// `ntdll!_alloca_probe`) is the aligning role: `at_the_jump` already
/// checked the rounding, and the plain probe is what an aligning one ends
/// in.
#[test]
fn an_anchored_aligning_stub_tail_jumping_to_the_plain_probe_import_is_inferred() {
    for align in [8u8, 16] {
        let image = image_entered_at(
            false,
            &[
                aligned32_through_import(i32::from(align), false),
                calls_with_size32(0x2000, 0),
            ],
            0,
            1,
        );
        let got = answer_with_imports(&image, &one_import("ntdll.dll", "_alloca_probe"));
        let helper = got
            .at(rva(0))
            .unwrap_or_else(|| panic!("{align}: {:?}", got.candidates));
        assert_eq!(helper.kind, CrtHelperKind::AllocaProbeAligned { align });
        assert!(
            matches!(&helper.effect, Effect::ByName { abi } if abi.exit == HelperExit::TransfersToImport { import: "ntdll.dll!_alloca_probe".to_string() }),
            "{:?}",
            helper.effect
        );
        assert!(got.candidates.is_empty(), "{:?}", got.candidates);
    }
    // The same stub through a library of no CRT (ruling N2) stays a
    // candidate.
    let image = image_entered_at(
        false,
        &[
            aligned32_through_import(16, false),
            calls_with_size32(0x2000, 0),
        ],
        0,
        1,
    );
    let got = answer_with_imports(&image, &one_import("evil.dll", "_alloca_probe"));
    assert!(got.helpers.is_empty(), "{:?}", got.helpers);
    assert_eq!(got.candidates.len(), 1);
}

#[test]
fn a_run_names_the_encodings_the_differential_oracle_does_not_check() {
    let image = image(true, &[probe64()], 0);
    let (_, runs) = observed(&certify(&image, &[], 0, CrtHelperKind::StackProbe));
    for run in &runs {
        // The gs load is the census's named gap; `ret` is host-checked.
        assert!(
            run.uncovered.iter().any(|e| e == "Mov_r64_rm64+seg"),
            "{run:#?}"
        );
        assert!(!run.uncovered.iter().any(|e| e == "Retnq"), "{run:#?}");
        for e in &run.encodings {
            assert_eq!(
                run.uncovered.contains(e),
                !super::super::host_checked::is_host_checked(true, e),
                "{e}"
            );
        }
    }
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

// ----- the whole answer (`crt_helpers`, task R22 S2) -----

/// `crt_helpers` over `image`, with `names` as the caller's symbols (by
/// slot) when given.
fn answer(image: &PeImage, names: &[(u32, &str)]) -> crate::crt_helpers::CrtHelpers {
    let parsed = ParsedImage::new(image);
    let map = crate::function_map::FunctionMap::of_parsed(&parsed, None);
    let mut options = CrtHelperOptions::new();
    if !names.is_empty() {
        let base = image.base();
        let names: Vec<(u64, String)> = names
            .iter()
            .map(|&(slot, name)| (base + u64::from(rva(slot)), name.to_string()))
            .collect();
        options = options.with_symbols(std::sync::Arc::new(move |va| {
            names
                .iter()
                .find(|(at, _)| *at == va)
                .map(|(_, n)| n.clone())
        }));
    }
    crate::crt_helpers::crt_helpers(&parsed, &map, &options).expect("not cancelled")
}

/// S2 ruling 2, held after S4b's prefilter (controller ruling on
/// `entries_near`): on the named pass, a body the caller's symbols give a
/// role is answered though nothing calls it, no start of the map is there,
/// and its run holds no anchor site, so the prefilter decodes none of it.
/// The run from the entry (slot 0, `ret`) holds the probe at slot 1 after
/// the padding. It was seen red on `1223f7a7`'s code (`entries_near`); the
/// commit that adds it, `b1ad7a84`, also carries the fix, so the red is
/// reproduced only by checking that code out (review M-6).
#[test]
fn an_uncalled_symbol_named_body_in_a_run_with_no_site_is_answered() {
    let image = image_entered_at(false, &[ret_only(), alloca32()], 0, 0);
    let parsed = ParsedImage::new(&image);
    let map = crate::function_map::FunctionMap::of_parsed(&parsed, None);
    assert!(
        map.functions().iter().all(|f| f.start != rva(1))
            && map.candidates().iter().all(|c| c.start != rva(1)),
        "the map holds no start at the body"
    );
    let got = answer(&image, &[(1, "__alloca_probe")]);
    let helper = got.at(rva(1)).unwrap_or_else(|| panic!("{got:#?}"));
    assert_eq!(helper.kind, CrtHelperKind::AllocaProbe);
    assert!(
        matches!(
            &helper.identity.decided_by,
            IdentitySource::Name {
                source: crate::crt_helpers::CrtHelperNameSource::Symbols,
                ..
            }
        ),
        "{helper:?}"
    );
}

/// `crt_helpers` over `parsed` with `names` (by RVA) as both the caller's
/// resolver and its list.
fn answer_listed(
    parsed: &ParsedImage<'_>,
    names: &[(u32, &str)],
) -> crate::crt_helpers::CrtHelpers {
    let map = crate::function_map::FunctionMap::of_parsed(parsed, None);
    let base = parsed.image().base();
    let list: Vec<(u64, String)> = names
        .iter()
        .map(|&(rva, name)| (base + u64::from(rva), name.to_string()))
        .collect();
    let resolver_list = list.clone();
    let options = CrtHelperOptions::new()
        .with_symbols(std::sync::Arc::new(move |va| {
            resolver_list
                .iter()
                .find(|(at, _)| *at == va)
                .map(|(_, n)| n.clone())
        }))
        .with_symbol_list(std::sync::Arc::from(list));
    crate::crt_helpers::crt_helpers(parsed, &map, &options).expect("not cancelled")
}

/// Whether `got` answers or proposes anything with its body at `rva` in the
/// image.
fn holds_body_at(got: &crate::crt_helpers::CrtHelpers, rva: u32) -> bool {
    got.helpers.iter().any(|h| {
        matches!(&h.body, crate::crt_helpers::HelperBody::InImage { rva: body, .. } if *body == rva)
    }) || got.candidates.iter().any(|c| c.rva == rva)
}

/// Review I-2 (task R22 fix round 2): a listed symbol asks only where a
/// body can be. An `__imp_` name is an import slot's, never a body's, even
/// on an executable page; a listed address that is an import slot is no
/// body whatever its name; and an address past the code section's last byte
/// is not code, though it shares the section's page.
#[test]
fn a_listed_import_slot_or_a_byte_past_the_code_is_never_a_helper() {
    let image = image_entered_at(false, &[ret_only(), ret_only()], 0, 0);
    let parsed = ParsedImage::new(&image);
    let got = answer_listed(&parsed, &[(rva(1), "__imp___alloca_probe")]);
    assert!(!holds_body_at(&got, rva(1)), "{got:#?}");
    // A listed role name at an address the import directory gives a slot.
    let with_slot = ParsedImage::new(&image).with_imports(
        vec![PeImport {
            library: "ntdll.dll".to_string(),
            name: ImportName::Named("_chkstk".to_string()),
            iat_rva: rva(1),
        }],
        Vec::<ImportNote>::new(),
    );
    let got = answer_listed(&with_slot, &[(rva(1), "__alloca_probe")]);
    assert!(!holds_body_at(&got, rva(1)), "{got:#?}");
    // `.text` holds 0x200 bytes from 0x1000; 0x1240 is on its page, past it.
    let past = rva(2) + 0x40;
    let got = answer_listed(&parsed, &[(past, "__alloca_probe")]);
    assert!(!holds_body_at(&got, past), "{got:#?}");
}

/// Review R1-M1, the resolver's half of the `__imp_` refusal on its own: no
/// list, the caller's resolver names the map's entry `__imp___alloca_probe`,
/// and the body there is still no helper. The list's half cannot reach this
/// address (there is no list), so only `named_role`'s filter holds it.
#[test]
fn a_resolver_naming_an_import_slot_at_a_map_start_names_no_body() {
    let image = image_entered_at(false, &[ret_only(), ret_only()], 0, 0);
    let got = answer(&image, &[(0, "__imp___alloca_probe")]);
    assert!(!holds_body_at(&got, rva(0)), "{got:#?}");
    assert!(got.helpers.is_empty(), "{got:#?}");
}

/// Review R1-M1, the list's half of the `__imp_` refusal on its own: a
/// listed `__imp_` name inside the code, where no map start or entry lies,
/// is never asked of the resolver. `named_role` would drop the name if it
/// were asked, so the answer alone cannot tell the halves apart; what the
/// resolver is asked can.
#[test]
fn a_listed_import_slot_name_is_never_asked_of_the_resolver() {
    let image = image_entered_at(false, &[ret_only(), ret_only()], 0, 0);
    let parsed = ParsedImage::new(&image);
    let map = crate::function_map::FunctionMap::of_parsed(&parsed, None);
    let inside = image.base() + u64::from(rva(1) + 0x10);
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
    let log = asked.clone();
    let options = CrtHelperOptions::new()
        .with_symbols(std::sync::Arc::new(move |va| {
            log.lock().expect("not poisoned").push(va);
            (va == inside).then(|| "__imp___alloca_probe".to_string())
        }))
        .with_symbol_list(std::sync::Arc::from(vec![(
            inside,
            "__imp___alloca_probe".to_string(),
        )]));
    let got = crate::crt_helpers::crt_helpers(&parsed, &map, &options).expect("not cancelled");
    assert!(got.helpers.is_empty(), "{got:#?}");
    let asked = asked.lock().expect("not poisoned");
    assert!(
        !asked.contains(&inside),
        "the listed `__imp_` address was asked: {asked:x?}"
    );
}

/// Review R1-M2: the listed pass's code ranges are merged once, so a
/// section nested in or overlapping another still holds what the outer one
/// holds; a lookup by the last range starting at or below the address would
/// miss `0x70` below.
#[test]
fn the_listed_pass_code_ranges_hold_what_overlapping_sections_hold() {
    let code = crate::crt_helpers::CodeRanges::of(
        [
            (0x0, 0x100),
            (0x10, 0x20),
            (0x50, 0x60),
            (0x200, 0x200),
            (0x300, 0x310),
        ]
        .into_iter(),
    );
    for inside in [0x0, 0x15, 0x55, 0x70, 0xff, 0x300, 0x30f] {
        assert!(code.contains(inside), "{inside:#x}");
    }
    for outside in [0x100, 0x1ff, 0x200, 0x2ff, 0x310, u32::MAX] {
        assert!(!code.contains(outside), "{outside:#x}");
    }
}

/// The same body with the symbols listed
/// ([`CrtHelperOptions::with_symbol_list`]): asked there, answered, and no
/// entry of the code is decoded for it. With the closure alone the code is
/// decoded whole to find the entries.
#[test]
fn a_listed_symbol_answers_the_uncalled_body_without_decoding_for_entries() {
    let image = image_entered_at(false, &[ret_only(), alloca32()], 0, 0);
    let parsed = ParsedImage::new(&image);
    let map = crate::function_map::FunctionMap::of_parsed(&parsed, None);
    let at = image.base() + u64::from(rva(1));
    let resolver: std::sync::Arc<dyn Fn(u64) -> Option<String> + Send + Sync> =
        std::sync::Arc::new(move |va| (va == at).then(|| "__alloca_probe".to_string()));
    let closure_only = CrtHelperOptions::new().with_symbols(resolver.clone());
    let listed = closure_only
        .clone()
        .with_symbol_list(std::sync::Arc::from(vec![(
            at,
            "__alloca_probe".to_string(),
        )]));
    let run = |options: &CrtHelperOptions| {
        crate::work_meter::measure(|| {
            crate::crt_helpers::crt_helpers(&parsed, &map, options).expect("not cancelled")
        })
    };
    let (by_list, listed_work) = run(&listed);
    let (by_entries, closure_work) = run(&closure_only);
    for got in [&by_list, &by_entries] {
        let helper = got.at(rva(1)).unwrap_or_else(|| panic!("{got:#?}"));
        assert_eq!(helper.kind, CrtHelperKind::AllocaProbe);
    }
    // The certificate's own decode is the same in both; the entries' decode
    // of the code is the closure's alone.
    assert!(
        listed_work.decoded < closure_work.decoded,
        "{listed_work:?} {closure_work:?}"
    );
}

/// x86: `mov eax, size; call <slot target>; ret`: an `AllocaNoSub` anchor
/// at a function's entry.
fn calls_with_size32(size: i32, target: u32) -> Body {
    Box::new(move |a, _| {
        a.mov(eax, size)?;
        a.call(BASE32 + u64::from(rva(target)))?;
        a.ret()
    })
}

#[test]
fn a_body_named_as_the_cookie_check_that_clears_rbx_is_answered_refuted_with_pe0333() {
    let image = image(true, &[cookie64_clobbering_rbx(1), fast_fail(2)], K64);
    let got = answer(&image, &[(0, "__security_check_cookie")]);
    let helper = got
        .at(rva(0))
        .expect("answered: the name keeps the identity");
    assert_eq!(helper.kind, CrtHelperKind::SecurityCheckCookie);
    assert!(matches!(
        helper.identity.decided_by,
        IdentitySource::Name { .. }
    ));
    assert!(
        matches!(helper.effect, Effect::Refuted { .. }),
        "{:?}",
        helper.effect
    );
    assert_eq!(helper.effect.usable_abi(), None);
    assert_eq!(
        got.diagnostics
            .by_code(crate::diagnostics::CRT_HELPER_NAME_DISAGREES)
            .len(),
        1
    );
    assert!(got.partial.is_empty(), "{:?}", got.partial);
}

#[test]
fn an_anchored_alloca_probe_is_answered_by_its_anchor_with_an_observed_effect() {
    let image = image_entered_at(false, &[alloca32(), calls_with_size32(0x2000, 0)], 0, 1);
    let got = answer(&image, &[]);
    let helper = got.at(rva(0)).expect("the probe");
    assert_eq!(helper.kind, CrtHelperKind::AllocaProbe);
    assert_eq!(
        helper.identity.decided_by,
        IdentitySource::Anchor {
            shape: crate::crt_helpers::AnchorShape::AllocaNoSub,
            sites: 1
        }
    );
    match &helper.effect {
        Effect::Observed { runs, .. } => assert!(
            runs.iter().any(|r| r.inputs.label == "anchor size 0x2000"),
            "the anchor's own size is run: {:?}",
            runs.iter().map(|r| &r.inputs.label).collect::<Vec<_>>()
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_anchored_decoy_is_a_candidate_with_pe0332_and_never_a_helper() {
    let image = image_entered_at(false, &[ret_only(), calls_with_size32(0x2000, 0)], 0, 1);
    let got = answer(&image, &[]);
    assert!(got.helpers.is_empty(), "{:?}", got.helpers);
    assert_eq!(got.candidates.len(), 1);
    let candidate = &got.candidates[0];
    assert_eq!(candidate.rva, rva(0));
    assert_eq!(candidate.proposed, CrtHelperKind::AllocaProbe);
    assert_eq!(
        candidate.refusal.code,
        crate::diagnostics::CRT_HELPER_CANDIDATE_REFUSED
    );
}

// ----- hostile inputs (task R22 design §1.4 and §2: S4) -----

/// x86 `.text` of `count` callers, each a function the entry calls (so a
/// start the map holds) doing `mov eax, 0x2000; call decoy_i; ret`, and
/// `count` distinct decoys, each `decoy`'s bytes: the hostile "an anchor
/// site at every distinct target" image, as a file.
fn decoys32_file(count: u32, decoy: &[u8]) -> Vec<u8> {
    let callers = 0x1000 + (5 * count + 1).div_ceil(0x10) * 0x10;
    let decoys = callers + 0x10 * count;
    let stride = decoy.len().max(1) as u32;
    let len = (decoys + stride * count - 0x1000) as usize;
    let mut text = vec![0xCCu8; len];
    let rel = |from_end: u32, to: u32| (to.wrapping_sub(from_end)).to_le_bytes();
    for i in 0..count {
        let call_at = 0x1000 + 5 * i;
        let caller = callers + 0x10 * i;
        let decoy_at = decoys + stride * i;
        let at = (call_at - 0x1000) as usize;
        text[at] = 0xE8;
        text[at + 1..at + 5].copy_from_slice(&rel(call_at + 5, caller));
        let at = (caller - 0x1000) as usize;
        text[at] = 0xB8;
        text[at + 1..at + 5].copy_from_slice(&0x2000u32.to_le_bytes());
        text[at + 5] = 0xE8;
        text[at + 6..at + 10].copy_from_slice(&rel(caller + 10, decoy_at));
        text[at + 10] = 0xC3;
        let at = (decoy_at - 0x1000) as usize;
        text[at..at + decoy.len()].copy_from_slice(decoy);
    }
    text[(5 * count) as usize] = 0xC3;
    test_image::build_file(false, &[(".text", 0x1000, CODE, text)], &[], 0x1000)
}

/// `count` decoys in a `crt_helpers` answer over `file`, measured.
fn answer_file(
    file: &[u8],
    blind: bool,
) -> (crate::crt_helpers::CrtHelpers, crate::work_meter::Work) {
    let image = PeImage::load(file).expect("the test image loads");
    let parsed = ParsedImage::new(&image);
    let map = crate::function_map::FunctionMap::of_parsed(&parsed, None);
    let options = CrtHelperOptions::new().ignore_image_names(blind);
    let (got, work) =
        crate::work_meter::measure(|| crate::crt_helpers::crt_helpers(&parsed, &map, &options));
    (got.expect("not cancelled"), work)
}

/// Design §2, hostile: 10^5 anchor sites over distinct targets. Each shape
/// keeps its cap: 32 bodies are run, the rest are named in a `PE0334` and
/// the answer is partial; the certificates stay within the step budget.
#[test]
fn a_hundred_thousand_anchor_sites_over_distinct_decoys_keep_the_cap() {
    let file = decoys32_file(100_000, &[0xC3]);
    let (got, work) = answer_file(&file, true);
    assert!(got.helpers.is_empty(), "{:?}", got.helpers);
    assert_eq!(
        got.candidates.len(),
        crate::limits::MAX_CRT_HELPER_CANDIDATES_PER_SHAPE
    );
    assert!(
        got.partial
            .contains(&CrtHelpersPartialReason::CandidateCap {
                shape: crate::crt_helpers::AnchorShape::AllocaNoSub,
                proposed: 100_000,
                kept: crate::limits::MAX_CRT_HELPER_CANDIDATES_PER_SHAPE,
            }),
        "{:?}",
        got.partial
    );
    assert!(
        !got.diagnostics
            .by_code(crate::diagnostics::CRT_HELPER_CEILING)
            .is_empty()
    );
    assert!(
        work.emulated <= crate::limits::MAX_CRT_HELPER_STEPS_PER_IMAGE,
        "{work:?}"
    );
}

/// Design §2, hostile: anchored decoys that spin. The cap keeps 32; each
/// of the alloca family's three roles stops at its first run's own step
/// limit (`PE0335`, partial), so a decoy costs three runs, not the 22 of
/// three roles run out.
#[test]
fn spinning_anchored_decoys_cost_three_runs_each() {
    let file = decoys32_file(40, &[0xEB, 0xFE]);
    let (got, work) = answer_file(&file, true);
    let cap = crate::limits::MAX_CRT_HELPER_CANDIDATES_PER_SHAPE;
    assert!(got.helpers.is_empty(), "{:?}", got.helpers);
    assert_eq!(got.candidates.len(), cap);
    let budget_stops = got
        .partial
        .iter()
        .filter(|p| matches!(p, CrtHelpersPartialReason::CertificateBudget { .. }))
        .count();
    assert_eq!(budget_stops, cap, "{:?}", got.partial);
    assert_eq!(
        work.emulated,
        3 * cap as u64 * (crate::limits::MAX_CERTIFICATE_STEPS + 1),
        "{work:?}"
    );
}

/// Design §2, hostile: 300 spinning bodies a caller's symbols name as a
/// probe (a name is not capped per shape). The image's step budget is
/// spent, the bodies left are counted and not run (`PE0334`, partial), and
/// the emulated total stays within the budget and one certificate's
/// overshoot.
#[test]
fn named_spinners_spend_the_image_budget_and_no_more() {
    const N: u32 = 300;
    let mut text = vec![0xCCu8; 0x10 * N as usize];
    for i in 0..N as usize {
        // `mov eax, eax; jmp $`: an entry after `int3` padding, where the
        // linear pass asks the symbols.
        text[0x10 * i..0x10 * i + 4].copy_from_slice(&[0x89, 0xC0, 0xEB, 0xFE]);
    }
    let image = test_image::build(false, &[(".text", 0x1000, CODE, text)], &[], 0x1000);
    let parsed = ParsedImage::new(&image);
    let map = crate::function_map::FunctionMap::of_parsed(&parsed, None);
    let base = image.base();
    let options = CrtHelperOptions::new().with_symbols(std::sync::Arc::new(move |va| {
        let rva = va.checked_sub(base)?;
        (rva >= 0x1000 && rva < 0x1000 + 0x10 * u64::from(N) && rva.is_multiple_of(0x10))
            .then(|| "_chkstk".to_string())
    }));
    let (got, work) =
        crate::work_meter::measure(|| crate::crt_helpers::crt_helpers(&parsed, &map, &options));
    let got = got.expect("not cancelled");
    assert!(
        got.partial.iter().any(
            |p| matches!(p, CrtHelpersPartialReason::StepBudget { bodies_left, .. } if *bodies_left > 0)
        ),
        "{:?}",
        got.partial
    );
    let overshoot = 8 * (crate::limits::MAX_CERTIFICATE_STEPS + 1);
    assert!(
        work.emulated >= crate::limits::MAX_CRT_HELPER_STEPS_PER_IMAGE
            && work.emulated <= crate::limits::MAX_CRT_HELPER_STEPS_PER_IMAGE + overshoot,
        "{work:?}"
    );
}

/// Design §2, hostile: a register-convention call, `mov eax, imm; call f`,
/// to an ordinary function that takes `eax` as an argument. It is
/// anchored, run, and refused: a candidate, never a helper.
#[test]
fn a_register_convention_call_is_a_refused_candidate() {
    let scale: Body = Box::new(|a, _| {
        a.mov(ecx, eax)?;
        a.shl(ecx, 2)?;
        a.mov(eax, ecx)?;
        a.ret()
    });
    let image = image_entered_at(false, &[scale, calls_with_size32(0x2000, 0)], 0, 1);
    let got = answer(&image, &[]);
    assert!(got.helpers.is_empty(), "{:?}", got.helpers);
    assert_eq!(got.candidates.len(), 1, "{:?}", got.candidates);
    assert_eq!(
        got.candidates[0].refusal.code,
        crate::diagnostics::CRT_HELPER_CANDIDATE_REFUSED
    );
}

/// Design §2, hostile: a candidate that probes as the role but also writes
/// over the image's code, and one that tests the sandbox (reads the PEB
/// through `fs:[30h]` and writes it). Neither is a helper with an observed
/// effect.
#[test]
fn a_candidate_that_writes_the_image_or_the_peb_is_no_observed_helper() {
    let writes_image: Body = Box::new(|a, _| {
        a.mov(dword_ptr(BASE32 + u64::from(rva(3))), 0x9090_9090u32 as i32)?;
        a.jmp(BASE32 + u64::from(rva(2)))
    });
    let writes_peb: Body = Box::new(|a, _| {
        a.push(ecx)?;
        a.mov(ecx, dword_ptr(0x30).fs())?;
        a.mov(byte_ptr(ecx + 2), 1)?;
        a.pop(ecx)?;
        a.jmp(BASE32 + u64::from(rva(2)))
    });
    for (what, body) in [("the image", writes_image), ("the PEB", writes_peb)] {
        let image = image_entered_at(
            false,
            &[body, calls_with_size32(0x2000, 0), alloca32(), ret_only()],
            0,
            1,
        );
        let got = answer(&image, &[]);
        let observed = got.helpers.iter().any(|h| {
            matches!(h.body, HelperBody::InImage { rva: r, .. } if r == rva(0))
                && matches!(h.effect, Effect::Observed { .. })
        });
        assert!(!observed, "{what}: {:#?}", got.helpers);
    }
}

/// Mutation probe 12 (design §3.6): the blind pass reads no export and no
/// import name. An image exporting `_chkstk` at an unanchored probe and
/// importing `_alloca_probe` from ntdll answers both on the named pass and
/// nothing on the blind one (the oracle's blind pass runs a scrubbed image,
/// so only a test on an image that keeps its names can see this).
#[test]
fn the_blind_pass_reads_no_export_and_no_import_name() {
    let (edata, size) = export_section(0x3000, &[(rva(0), "_chkstk")]);
    let file = image_file(
        false,
        &[alloca32()],
        0,
        0,
        &[(".edata", 0x3000, RDATA, edata)],
        &[(0, 0x3000, size)],
    );
    let image = PeImage::load(&file).expect("the test image loads");
    let imports = one_import("ntdll.dll", "_alloca_probe");
    let run = |blind: bool| {
        let parsed =
            ParsedImage::new(&image).with_imports(imports.clone(), Vec::<ImportNote>::new());
        let map = crate::function_map::FunctionMap::of_parsed(&parsed, None);
        crate::crt_helpers::crt_helpers(
            &parsed,
            &map,
            &CrtHelperOptions::new().ignore_image_names(blind),
        )
        .expect("not cancelled")
    };
    let named = run(false);
    assert!(named.at(rva(0)).is_some(), "{named:?}");
    assert!(
        named
            .helpers
            .iter()
            .any(|h| matches!(h.body, HelperBody::Imported { .. })),
        "{named:?}"
    );
    let blind = run(true);
    assert!(blind.helpers.is_empty(), "{:?}", blind.helpers);
}

// ----- the fuzz seeds (task R22 S4) -----

/// An export directory at `rva` naming each `(body rva, name)`, and its
/// size: the `.edata` section of a seed.
fn export_section(rva: u32, exports: &[(u32, &str)]) -> (Vec<u8>, u32) {
    let mut sorted: Vec<(u32, &str)> = exports.to_vec();
    sorted.sort_by_key(|&(_, name)| name);
    let n = sorted.len() as u32;
    let functions = rva + 0x28;
    let names = functions + 4 * n;
    let ordinals = names + 4 * n;
    let mut strings_at = ordinals + 2 * n;
    let mut bytes = vec![0u8; 0x28];
    let module = strings_at;
    let mut strings = b"seed.dll\0".to_vec();
    strings_at += strings.len() as u32;
    let put = |bytes: &mut Vec<u8>, at: usize, v: u32| {
        bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    put(&mut bytes, 0x0C, module);
    put(&mut bytes, 0x10, 1);
    put(&mut bytes, 0x14, n);
    put(&mut bytes, 0x18, n);
    put(&mut bytes, 0x1C, functions);
    put(&mut bytes, 0x20, names);
    put(&mut bytes, 0x24, ordinals);
    let mut name_rvas = Vec::new();
    for &(_, name) in &sorted {
        name_rvas.push(strings_at);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        strings_at += name.len() as u32 + 1;
    }
    for &(body, _) in &sorted {
        bytes.extend_from_slice(&body.to_le_bytes());
    }
    for at in name_rvas {
        bytes.extend_from_slice(&at.to_le_bytes());
    }
    for i in 0..n as u16 {
        bytes.extend_from_slice(&i.to_le_bytes());
    }
    bytes.extend_from_slice(&strings);
    let size = bytes.len() as u32;
    (bytes, size)
}

/// x86 `/GS` frame: the prologue stores `cookie ^ ebp` to `[ebp-4]`; the
/// epilogue loads it, `xor`s it with `ebp` and calls the check at `check`.
fn gs_frame32(check: u32) -> Body {
    Box::new(move |a, _| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.sub(esp, 8)?;
        a.mov(eax, dword_ptr(BASE32 + u64::from(COOKIE_RVA)))?;
        a.xor(eax, ebp)?;
        a.mov(dword_ptr(ebp - 4), eax)?;
        a.mov(ecx, dword_ptr(ebp - 4))?;
        a.xor(ecx, ebp)?;
        a.call(BASE32 + u64::from(rva(check)))?;
        a.mov(esp, ebp)?;
        a.pop(ebp)?;
        a.ret()
    })
}

/// x64 function whose prologue asks the probe at `target` for `size` and
/// subtracts it, `.pdata` and unwind info at `0x3000` binding the size.
fn calls_with_size64(size: i32, target: u32) -> Body {
    Box::new(move |a, _| {
        a.mov(eax, size)?;
        a.call(BASE64 + u64::from(rva(target)))?;
        a.sub(rsp, rax)?;
        a.add(rsp, rax)?;
        a.ret()
    })
}

/// The `.xdata` section at `0x3000` for [`calls_with_size64`] at `slot`:
/// its `UNWIND_INFO` (a 13-byte prologue, `UWOP_ALLOC_LARGE` of `size` at
/// offset 13) then its `.pdata` entry, and the exception directory.
fn x64_unwind_for(slot: u32, size: u32) -> (test_image::Section<'static>, (usize, u32, u32)) {
    let slots = (size / 8) as u16;
    let mut bytes = vec![0x01, 13, 2, 0, 13, 0x01];
    bytes.extend_from_slice(&slots.to_le_bytes());
    bytes.resize(0x10, 0);
    let pdata = test_image::pdata(&[(rva(slot), rva(slot) + 0x14, 0x3000)]);
    bytes.extend_from_slice(&pdata);
    ((".xdata", 0x3000, RDATA, bytes), (3, 0x3010, 12))
}

/// The synthetic seeds of the `crt_helpers` fuzz target, by name: each a
/// shape this file's tests lay, written from its own bodies.
fn fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    const K32: u64 = 0xBB40_E64E;
    let (edata32, edata32_size) = export_section(
        0x3000,
        &[(rva(0), "_chkstk"), (rva(1), "@__security_check_cookie@4")],
    );
    let (edata64, edata64_size) = export_section(0x3000, &[(rva(0), "__security_check_cookie")]);
    let (xdata, pdata_dir) = x64_unwind_for(1, 0x2000);
    vec![
        (
            "x86-alloca-probe-anchored",
            image_file(
                false,
                &[alloca32(), calls_with_size32(0x2000, 0)],
                0,
                1,
                &[],
                &[],
            ),
        ),
        (
            "x86-aligned-probe-anchored",
            image_file(
                false,
                &[alloca32(), aligned32(16, 0), calls_with_size32(0x2000, 1)],
                0,
                2,
                &[],
                &[],
            ),
        ),
        (
            "x86-cookie-slot-paired",
            image_file(
                false,
                &[cookie32(1), fast_fail(2), gs_frame32(0)],
                K32,
                2,
                &[],
                &[],
            ),
        ),
        (
            "x86-named-by-exports",
            image_file(
                false,
                &[alloca32(), cookie32(2), fast_fail(2)],
                K32,
                0,
                &[(".edata", 0x3000, RDATA, edata32)],
                &[(0, 0x3000, edata32_size)],
            ),
        ),
        (
            "x64-probe-bound-to-its-unwind",
            image_file(
                true,
                &[probe64(), calls_with_size64(0x2000, 0)],
                0,
                1,
                &[xdata],
                &[pdata_dir],
            ),
        ),
        (
            "x64-cookie-named-by-export",
            image_file(
                true,
                &[cookie64(1), fast_fail(2)],
                K64,
                0,
                &[(".edata", 0x3000, RDATA, edata64)],
                &[(0, 0x3000, edata64_size)],
            ),
        ),
        (
            "hostile-thunk-cycle",
            image_file(
                false,
                &[
                    Box::new(|a: &mut CodeAssembler, _| a.jmp(BASE32 + u64::from(rva(1)))),
                    Box::new(|a: &mut CodeAssembler, _| a.jmp(BASE32 + u64::from(rva(0)))),
                    calls_with_size32(0x2000, 0),
                ],
                0,
                2,
                &[],
                &[],
            ),
        ),
        ("hostile-decoys-past-the-cap", decoys32_file(40, &[0xC3])),
        ("hostile-spinning-decoys", decoys32_file(40, &[0xEB, 0xFE])),
        ("hostile-named-spinners", named_spinners32_file(300)),
    ]
}

/// x86 image of `count` bodies `mov eax, eax; jmp $`, every one exported as
/// `_chkstk`: the named pass certifies each (a name is not capped per
/// shape) until the image's step budget is spent.
fn named_spinners32_file(count: u32) -> Vec<u8> {
    let mut text = vec![0xCCu8; 0x10 * count as usize];
    let mut exports = Vec::new();
    for i in 0..count {
        let at = 0x10 * i as usize;
        text[at..at + 4].copy_from_slice(&[0x89, 0xC0, 0xEB, 0xFE]);
        exports.push((0x1000 + 0x10 * i, "_chkstk"));
    }
    let edata_rva = 0x1000 + (text.len() as u32).div_ceil(0x1000) * 0x1000;
    let (edata, size) = export_section(edata_rva, &exports);
    test_image::build_file(
        false,
        &[
            (".text", 0x1000, CODE, text),
            (".edata", edata_rva, RDATA, edata),
        ],
        &[(0, edata_rva, size)],
        0x1000,
    )
}

/// Where the seeds are committed.
fn seed_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/crt_helpers")
}

/// Writes every seed. Run by hand after a change to a builder:
/// `cargo test -p rdex --lib bless_the_crt_helpers_fuzz_seeds -- --ignored`.
#[test]
#[ignore = "writes rdex/tests/fuzz_seeds/crt_helpers; run by hand after a change to a seed's builder"]
fn bless_the_crt_helpers_fuzz_seeds() {
    let dir = seed_dir();
    std::fs::create_dir_all(&dir).expect("the seed directory");
    for (name, bytes) in fuzz_seeds() {
        let path = dir.join(format!("{name}.bin"));
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
}

/// The committed seeds are exactly what the builders lay, every one loads,
/// and the named ones answer what they were laid for.
#[test]
fn the_committed_crt_helpers_seeds_are_the_test_images() {
    let dir = seed_dir();
    let built = fuzz_seeds();
    for (name, bytes) in &built {
        PeImage::load(bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let path = dir.join(format!("{name}.bin"));
        let committed = std::fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "{}: {e}; run `cargo test -p rdex --lib bless_the_crt_helpers_fuzz_seeds -- --ignored`",
                path.display()
            )
        });
        assert!(
            committed == *bytes,
            "{} is not the image its builder lays now; re-bless it",
            path.display()
        );
    }
    let committed = std::fs::read_dir(&dir)
        .expect("the seed directory")
        .filter_map(Result::ok)
        .count();
    assert_eq!(
        committed,
        built.len(),
        "{} holds a file no builder writes",
        dir.display()
    );
    // What the shaped seeds answer, so a seed that silently stopped
    // reaching its path is red.
    let answered = |name: &str, blind: bool| {
        let (_, bytes) = built.iter().find(|(n, _)| *n == name).expect("a seed");
        answer_file(bytes, blind).0
    };
    let kinds = |got: &crate::crt_helpers::CrtHelpers| -> Vec<CrtHelperKind> {
        got.helpers.iter().map(|h| h.kind.clone()).collect()
    };
    assert_eq!(
        kinds(&answered("x86-alloca-probe-anchored", true)),
        vec![CrtHelperKind::AllocaProbe]
    );
    assert!(
        kinds(&answered("x86-aligned-probe-anchored", true))
            .contains(&CrtHelperKind::AllocaProbeAligned { align: 16 })
    );
    assert!(
        kinds(&answered("x86-cookie-slot-paired", true))
            .contains(&CrtHelperKind::SecurityCheckCookie)
    );
    let named = answered("x86-named-by-exports", false);
    assert!(
        kinds(&named).contains(&CrtHelperKind::AllocaProbe),
        "{named:?}"
    );
    assert!(
        kinds(&named).contains(&CrtHelperKind::SecurityCheckCookie),
        "{named:?}"
    );
    assert!(answered("x86-named-by-exports", true).helpers.is_empty());
    assert_eq!(
        kinds(&answered("x64-probe-bound-to-its-unwind", true)),
        vec![CrtHelperKind::StackProbe]
    );
    assert!(
        kinds(&answered("x64-cookie-named-by-export", false))
            .contains(&CrtHelperKind::SecurityCheckCookie)
    );
    assert!(
        !answered("hostile-decoys-past-the-cap", true)
            .partial
            .is_empty()
    );
    assert!(!answered("hostile-spinning-decoys", true).partial.is_empty());
    assert!(
        answered("hostile-named-spinners", false)
            .partial
            .iter()
            .any(|p| matches!(p, CrtHelpersPartialReason::StepBudget { .. }))
    );
}
