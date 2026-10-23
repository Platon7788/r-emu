//! The behavioural certificate of each CRT helper role (task R22 S0b): the
//! body is run in the sandbox ([`crate::sandbox`]) on inputs fixed per
//! **role**, never per body, and what it did is judged twice — does it
//! behave as the role at all (its identity), and do the runs lie inside the
//! role's contract (its effect).
//!
//! # The runs
//!
//! Every run states every general register but the stack pointer: the
//! role's inputs, and a distinct marker in each other one, so a register
//! the body changes is seen whatever it writes. `RFLAGS` starts at `0x202`.
//! The thread block's `StackLimit` is the sandbox's (the stack's top less
//! 16 KiB) unless the run says otherwise.
//!
//! | role | runs (size in `rax`/`eax`) |
//! |---|---|
//! | `StackProbe` | `0x7000`; `0x10`; `0x10_0000` with `StackLimit` a page below the size's end |
//! | `AllocaProbe` | `0x3000`; `0x10`; `0x1001` (odd: an aligning probe moves the stack pointer elsewhere); `0x10_0000` |
//! | `AllocaProbeAligned{a}` | `0x3000`; `0x1001` with the stack pointer `≡ 0` and `≡ 4 (mod 16)` |
//! | `SecurityCheckCookie` | A: the global and `rcx` both `K`; B: `rcx` = `K ^ 1`; C (x64, recorded, not judged): both `K` with the top 16 bits set |
//! | `ReportGsFailure` | `rcx` = `K ^ 1`, the global `K` |
//!
//! `K` is the image's own initial `SecurityCookie` word when it is non-zero
//! (and, on x64, has its top 16 bits clear), else the CRT's default
//! (`0x0000_2B99_2DDF_A232`, `0xBB40_E64E`); the run names which.
//!
//! # Identity
//!
//! * **A probe** returns, moves the stack pointer as the role says
//!   (`StackProbe`: not at all; `AllocaProbe`: down by exactly the size;
//!   `AllocaProbeAligned{a}`: down by the size and then to the next
//!   multiple of `a` below, by less than `a`), and touches the stack pages
//!   below its entry in strictly descending order, every page from the
//!   stack limit (or its entry page, if higher) down to the page the new
//!   frame ends in, and nothing below that page. A probe whose first run
//!   leaves by a tail `jmp` through an import (the stack pointer where the
//!   call left it) must leave through that import on every run, writing
//!   nothing of the caller's frame, as a pure stub of the role that hands
//!   the import what the role promises (fix round 1, review C1: no register
//!   outside the contract changed, the size unchanged, or for an aligning
//!   probe grown to the alignment, judged as in the image): it is then
//!   [`CertificateOutcome::Inferred`], its effect the role's contract by
//!   name, the import named. Whether the import plays the role is its
//!   name's to say, which the assembly reads on the anchor path.
//! * **The cookie check** returns on run A, and on run B does not return
//!   to the caller and either **leaves the check** for a local function F —
//!   the first unconditional `jmp`, or `call` that never came back
//!   ([`crate::sandbox::Run::resumed`]), into the image's code **outside
//!   the check's own extent** (the span the check executed on run A and on
//!   run B before the transfer, and its `.pdata` function on x64; fix round
//!   1, review I1: a join, a loop or `jmp $` inside the check is not where
//!   it leaves) — or itself stops at a listed ending (`int 29h` with code
//!   2, or a call through `IsProcessorFeaturePresent(23)` or
//!   `RaiseFailFastException`; see [`crate::sandbox::listed_import_ending`]).
//!   Ruling C (2026-10-23): what F does after that does not decide the
//!   check's identity. A run B that a limit of the sandbox stops (its step
//!   or page budget) showed no mismatch path, and certifies nothing
//!   ([`RunEnding::Limit`]: `PE0335`).
//! * **The failure report F** is judged by the rest of run B
//!   ([`super::FailureReport`]): a listed ending makes its effect observed,
//!   any other stop makes it the role's contract by name, the stop named,
//!   and its identity is inferred from being the check's mismatch target.
//!   Certified alone ([`certify_at`](super::certify_at) on its own
//!   address, with `rcx` = `K ^ 1`), it must not return and must stop at a
//!   listed ending.
//!
//! # Effect
//!
//! For each run that returned: the registers it changed lie in the
//! contract's `may_clobber`, the direction flag is clear, and nothing at or
//! above the stack pointer before the call (the caller's frame) was
//! written. A run outside the contract makes the effect
//! [`Effect::Refuted`]: no ABI is reported.

use remu64::Register;

use super::host_checked::is_host_checked;
use super::{
    CertificateOutcome, CertificateRefusal, CertificateRun, CrtHelperKind, Effect, FailureReport,
    GprSet, HelperAbi, HelperExit, Identity, IdentitySource, MismatchPath, NotRunCause,
    ObservedAbi, RunEnding, RunInputs, RunLimit, SpEffect, StackTouch,
};
use crate::cancel::{CancelProbe, Cancelled, Checkpoint};
use crate::evidence::Tier;
use crate::parsed_image::ParsedImage;
use crate::pe_load_config::read_pe_load_config;
use crate::sandbox::{Ending, GPRS, ListedEnding, Run, Sandbox, SandboxError, Spec, Word};

const PAGE: u64 = 0x1000;
/// `CF`, `PF`, `AF`, `ZF`, `SF`, `OF`.
const STATUS_FLAGS: u64 = 0x8D5;
const DIRECTION_FLAG: u64 = 0x400;
/// `RFLAGS` at the start of every run: `IF` and the reserved bit.
const INITIAL_FLAGS: u64 = 0x202;

/// The sizes a balanced probe is run with; the last with `StackLimit` a
/// page below the size's end.
pub(crate) const STACK_PROBE_SIZES: [u64; 3] = [0x7000, 0x10, 0x10_0000];
/// The sizes an alloca probe is run with.
pub(crate) const ALLOCA_PROBE_SIZES: [u64; 4] = [0x3000, 0x10, 0x1001, 0x10_0000];
/// An aligning probe's runs: (size, how far below the usual start the
/// stack pointer is). The start is 16-aligned, so the two `0x1001` runs
/// have the stack pointer `≡ 0` and `≡ 4 (mod 16)`.
pub(crate) const ALIGNED_PROBE_RUNS: [(u64, u64); 3] = [(0x3000, 0), (0x1001, 0), (0x1001, 12)];
/// The CRT's default cookies (`__security_init_cookie`'s
/// `DEFAULT_SECURITY_COOKIE`), used when the image's own word is unusable.
pub(crate) const DEFAULT_COOKIE_64: u64 = 0x0000_2B99_2DDF_A232;
pub(crate) const DEFAULT_COOKIE_32: u64 = 0xBB40_E64E;

/// The marker a run lays in general register `n` when the role states no
/// input there: distinct per register, and on x64 with its upper half set,
/// so a 32-bit write that clears it is seen.
fn marker(n: usize, wide: bool) -> u64 {
    if wide {
        0x5EED_0000_5EED_0000 | ((n as u64) << 8)
    } else {
        0x5EED_0000 | ((n as u64) << 8)
    }
}

/// The contract of `kind` at a width, with the exit the runs fixed.
pub(super) fn contract(kind: &CrtHelperKind, wide: bool, exit: HelperExit) -> HelperAbi {
    let probe = |may_clobber, sp| HelperAbi {
        reads: GprSet::RAX,
        may_clobber,
        flags_clobbered: true,
        sp,
        exit: exit.clone(),
        stack_touch: StackTouch::ProbesDescending,
    };
    match kind {
        // Fixed from S0b's observations: no balanced probe changed a
        // register on any run — MSVC x64 `__chkstk` (21 bodies across System32,
        // the kernel images and the fixtures, and ntdll's export) saves and
        // restores the `r10` and `r11` the x64 convention would let it
        // clobber, and the x86 balanced probe (MinGW's algorithm) keeps every
        // register. A body that changes one is refuted, not believed.
        CrtHelperKind::StackProbe => probe(GprSet::EMPTY, SpEffect::Balanced),
        CrtHelperKind::AllocaProbe => probe(
            GprSet::RAX,
            SpEffect::DownByRegister {
                register: 0,
                align: None,
            },
        ),
        CrtHelperKind::AllocaProbeAligned { align } => probe(
            GprSet::RAX,
            SpEffect::DownByRegister {
                register: 0,
                align: Some(*align),
            },
        ),
        // Fixed from S0b's observations: on x64 every matching run returned
        // with `rcx` = `rol(K, 16)` (the check's top-16-bits test leaves it
        // rotated), so `rcx` is changed; on x86 no run changed a register.
        CrtHelperKind::SecurityCheckCookie => HelperAbi {
            reads: GprSet::RCX,
            may_clobber: if wide { GprSet::RCX } else { GprSet::EMPTY },
            flags_clobbered: true,
            sp: SpEffect::Balanced,
            exit,
            stack_touch: StackTouch::OwnFrame,
        },
        CrtHelperKind::ReportGsFailure => HelperAbi {
            reads: GprSet::RCX,
            may_clobber: GprSet::ALL_BUT_SP,
            flags_clobbered: true,
            sp: SpEffect::Balanced,
            exit,
            stack_touch: StackTouch::OwnFrame,
        },
        CrtHelperKind::GsHandlerCheck(_) => HelperAbi {
            reads: GprSet::EMPTY,
            may_clobber: GprSet::ALL_BUT_SP,
            flags_clobbered: true,
            sp: SpEffect::Balanced,
            exit: HelperExit::HandlerDisposition,
            stack_touch: StackTouch::OwnFrame,
        },
    }
}

/// One run to make.
struct Plan {
    label: String,
    /// The role's inputs, by register number.
    inputs: Vec<(u8, u64)>,
    bias: u64,
    stack_limit: Option<u64>,
    cookie: Option<(u64, u64, &'static str)>,
    /// Recorded, not judged.
    recorded_only: bool,
}

impl Plan {
    fn new(label: impl Into<String>, inputs: Vec<(u8, u64)>) -> Self {
        Plan {
            label: label.into(),
            inputs,
            bias: 0,
            stack_limit: None,
            cookie: None,
            recorded_only: false,
        }
    }
}

/// One run made: the sandbox's record, the run as reported, and the stack
/// pointer before the call.
struct Made {
    run: Run,
    report: CertificateRun,
    sp_before: u64,
    recorded_only: bool,
}

/// Why no certificate: a run could not be made (`NotRun`), or the caller
/// cancelled.
enum Stop {
    NotRun(String, NotRunCause),
    Cancelled,
}

impl From<Stop> for Result<CertificateOutcome, Cancelled> {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::NotRun(reason, cause) => Ok(CertificateOutcome::NotRun { reason, cause }),
            Stop::Cancelled => Err(Cancelled),
        }
    }
}

/// The limit a sandbox that could not be laid, or could not lay a run,
/// reached.
fn sandbox_limit(error: &SandboxError) -> NotRunCause {
    NotRunCause::Limit(match error {
        SandboxError::Refused(_) => RunLimit::Room,
        SandboxError::Arithmetic(_) => RunLimit::Arithmetic,
    })
}

struct Runner<'s, 'a, 'c> {
    sandbox: &'s Sandbox<'a>,
    entry: u64,
    wide: bool,
    checkpoint: &'s Checkpoint<'c>,
}

impl Runner<'_, '_, '_> {
    fn mask(&self, value: u64) -> u64 {
        if self.wide {
            value
        } else {
            value & 0xFFFF_FFFF
        }
    }

    fn registers(&self) -> usize {
        if self.wide { 16 } else { 8 }
    }

    fn run(&self, plan: &Plan) -> Result<Made, Stop> {
        let mut stated: Vec<(u8, u64)> = (0..self.registers())
            .filter(|&n| n != 4)
            .map(|n| (n as u8, marker(n, self.wide)))
            .collect();
        for &(n, value) in &plan.inputs {
            if let Some(slot) = stated.iter_mut().find(|(m, _)| *m == n) {
                slot.1 = self.mask(value);
            }
        }
        let mut registers: Vec<(Register, u64)> = stated
            .iter()
            .map(|&(n, value)| (GPRS[n as usize], value))
            .collect();
        registers.push((Register::RFLAGS, INITIAL_FLAGS));
        let overrides: Vec<(u64, Word)> = plan
            .cookie
            .iter()
            .map(|&(va, value, _)| (va, Word::Value(value)))
            .collect();
        let sp_before = self.sandbox.start_top() - plan.bias;
        let (floor, top) = (self.sandbox.stack_floor(), self.sandbox.stack().1);
        let stack_limit = plan
            .stack_limit
            .unwrap_or(top - crate::sandbox::STACK_LIMIT_BELOW_TOP);
        if !(floor..=top).contains(&stack_limit) {
            return Err(Stop::NotRun(
                format!(
                    "the run `{}` asks for a stack limit {stack_limit:#x} outside the stack's reservation",
                    plan.label
                ),
                NotRunCause::Limit(RunLimit::Room),
            ));
        }
        let spec = Spec {
            entry: self.entry,
            args: &[],
            callee_pops: false,
            table: &[],
            overrides: &overrides,
            returns: &[],
            stack_limit: Some(stack_limit),
            registers: &registers,
            sp_bias: plan.bias,
        };
        let run = self.sandbox.run(&spec, self.checkpoint).map_err(|e| {
            Stop::NotRun(
                format!("the run `{}` could not be laid: {e:?}", plan.label),
                sandbox_limit(&e),
            )
        })?;
        if run.ending == Ending::Cancelled {
            return Err(Stop::Cancelled);
        }
        let observed = self.observe(&run, &stated, sp_before);
        let ending = self.ending(&run);
        let encodings: Vec<String> = run
            .encodings
            .iter()
            .map(|e| {
                format!(
                    "{}{}{}{}",
                    e.name(),
                    if e.f2 { "+f2" } else { "" },
                    if e.f3 { "+f3" } else { "" },
                    if e.segment { "+seg" } else { "" }
                )
            })
            .collect();
        let uncovered = encodings
            .iter()
            .filter(|e| !is_host_checked(self.wide, e))
            .cloned()
            .collect();
        let report = CertificateRun {
            inputs: RunInputs {
                label: plan.label.clone(),
                registers: stated,
                sp: sp_before,
                stack_limit,
                cookie: plan.cookie,
            },
            ending,
            observed,
            steps: run.steps,
            encodings,
            uncovered,
        };
        Ok(Made {
            run,
            report,
            sp_before,
            recorded_only: plan.recorded_only,
        })
    }

    /// The body's RVA.
    fn entry_rva(&self) -> u32 {
        u32::try_from(self.entry - self.sandbox.image().base()).unwrap_or(u32::MAX)
    }

    /// The import a run left by a tail `jmp` through: it ended at an import
    /// with the stack pointer where the call left it (the caller's return
    /// address on top), so no `call` pushed a return into the body.
    fn tail_jump(&self, made: &Made) -> Option<String> {
        let width = if self.wide { 8 } else { 4 };
        match &made.report.ending {
            RunEnding::Import { name, .. }
                if Some(self.mask(made.run.registers[4])) == made.sp_before.checked_sub(width) =>
            {
                Some(name.clone())
            }
            _ => None,
        }
    }

    /// Where the instruction at `at` ends, decoded from the image.
    fn next_ip(&self, at: u64) -> Option<u64> {
        let image = self.sandbox.image();
        let rva = usize::try_from(at.checked_sub(image.base())?).ok()?;
        let bytes = crate::work_meter::image(image).view_at(rva, 15)?;
        let bitness = if self.wide { 64 } else { 32 };
        let mut decoder =
            iced_x86::Decoder::with_ip(bitness, bytes, at, iced_x86::DecoderOptions::NONE);
        let instruction = crate::work_meter::decode(&mut decoder);
        (!instruction.is_invalid()).then(|| instruction.next_ip())
    }

    /// The local function the mismatch run `b` left the check for and never
    /// came back from (ruling C; review I1): the first unconditional
    /// transfer into the image's code that is a `jmp`, or a `call` whose
    /// return address the run never reached, and whose target lies
    /// **outside the check's own extent**. The extent is the span from the
    /// lowest to the highest address the check executed: on the matching
    /// run `a`, on `b` up to the transfer (a resumed callee's code left
    /// out), and the `.pdata` function holding the entry (`own`), if any.
    /// A jump inside the check (a join, a loop, `jmp $`) is not where it
    /// leaves.
    fn leaves_for(&self, a: &Run, b: &Run, own: Option<(u64, u64)>) -> Option<u32> {
        let image = self.sandbox.image();
        let (mut lo, mut hi) = (self.entry, self.entry);
        let fold = |ip: u64, lo: &mut u64, hi: &mut u64| {
            *lo = (*lo).min(ip);
            *hi = (*hi).max(ip);
        };
        if let Some((begin, end)) = own {
            fold(begin, &mut lo, &mut hi);
            fold(end.saturating_sub(1).max(begin), &mut lo, &mut hi);
        }
        for &ip in &a.executed {
            fold(ip, &mut lo, &mut hi);
        }
        let position: std::collections::HashMap<u64, usize> = b
            .executed
            .iter()
            .enumerate()
            .map(|(i, &ip)| (ip, i))
            .collect();
        let mut folded = 0usize;
        // The return address of a resumed call whose callee is running.
        let mut in_callee: Option<u64> = None;
        for &(from, to) in &b.transfers {
            if let Some(&upto) = position.get(&from) {
                while folded <= upto && folded < b.executed.len() {
                    let ip = b.executed[folded];
                    if in_callee == Some(ip) {
                        in_callee = None;
                    }
                    if in_callee.is_none() {
                        fold(ip, &mut lo, &mut hi);
                    }
                    folded += 1;
                }
            }
            if in_callee.is_some() && (lo..=hi).contains(&from) {
                // Back in the check by a path the first visits did not show.
                in_callee = None;
            }
            if in_callee.is_some() {
                continue;
            }
            if b.resumed.contains(&from) {
                in_callee = self.next_ip(from);
                continue;
            }
            if (lo..=hi).contains(&to) {
                continue;
            }
            let Some(rva) = to
                .checked_sub(image.base())
                .and_then(|rva| u32::try_from(rva).ok())
            else {
                continue;
            };
            if image.is_code_rva(rva) {
                return Some(rva);
            }
        }
        None
    }

    fn ending(&self, run: &Run) -> RunEnding {
        match &run.ending {
            Ending::Returned => RunEnding::Returned,
            Ending::Interrupt { vector, code } if *vector == crate::sandbox::FAST_FAIL_VECTOR => {
                RunEnding::FastFail { code: *code }
            }
            Ending::Interrupt { vector, code } => RunEnding::Interrupt {
                vector: *vector,
                code: *code,
            },
            Ending::Import(i) => RunEnding::Import {
                name: self
                    .sandbox
                    .imports()
                    .get(*i)
                    .cloned()
                    .unwrap_or_else(|| format!("import #{i}")),
                first_argument: run.import_args[0],
            },
            Ending::Steps => RunEnding::Limit {
                limit: RunLimit::Steps,
                why: format!("the step budget ({} instructions)", run.steps),
            },
            Ending::Pages => RunEnding::Limit {
                limit: RunLimit::Pages,
                why: format!("the page budget ({} pages)", run.pages),
            },
            Ending::Room(why) => RunEnding::Limit {
                limit: RunLimit::Room,
                why: why.clone(),
            },
            Ending::Arithmetic(why) => RunEnding::Limit {
                limit: RunLimit::Arithmetic,
                why: why.clone(),
            },
            Ending::Tripwire(i) => RunEnding::Stopped(format!("the tripwire {i}")),
            Ending::Fault(why) => RunEnding::Stopped(why.clone()),
            Ending::Cancelled => RunEnding::Stopped("cancelled".to_string()),
        }
    }

    fn observe(&self, run: &Run, stated: &[(u8, u64)], sp_before: u64) -> ObservedAbi {
        let mut clobbered = 0u16;
        for &(n, value) in stated {
            if self.mask(run.registers[n as usize]) != value {
                clobbered |= 1 << n;
            }
        }
        let returned = run.ending == Ending::Returned;
        let sp_after = self.mask(run.registers[4]);
        let width = if self.wide { 8 } else { 4 };
        let entry_page = (sp_before - width) & !(PAGE - 1);
        let reference = sp_before & !(PAGE - 1);
        let mut pages_below: Vec<u64> = Vec::new();
        for access in &run.stack_log {
            if access.page < entry_page {
                let k = (reference - access.page) / PAGE;
                if pages_below.last() != Some(&k) {
                    pages_below.push(k);
                }
            }
        }
        ObservedAbi {
            clobbered: GprSet(clobbered),
            flags_changed: (run.rflags ^ INITIAL_FLAGS) & STATUS_FLAGS != 0,
            direction_set: run.rflags & DIRECTION_FLAG != 0,
            sp_delta: returned.then(|| sp_after as i64 - sp_before as i64),
            pages_below,
            caller_frame_written: run.stack_write_span.is_some_and(|(_, end)| end > sp_before),
            rcx_after: self.mask(run.registers[1]),
        }
    }
}

/// The probe's page rule (module doc): `target` is where the new frame
/// ends, `limit` the thread block's `StackLimit`.
fn probe_pages(made: &Made, target: u64, limit: u64, wide: bool) -> Result<(), String> {
    let pages = &made.report.observed.pages_below;
    let reference = made.sp_before & !(PAGE - 1);
    let target_page = target & !(PAGE - 1);
    let width = if wide { 8 } else { 4 };
    let entry_page = (made.sp_before - width) & !(PAGE - 1);
    if let Some(pair) = pages.windows(2).find(|w| w[1] <= w[0]) {
        return Err(format!(
            "it touched the stack page {} pages below the start after the one {} below: not in descending order",
            pair[1], pair[0]
        ));
    }
    let deepest = (reference - target_page) / PAGE;
    if let Some(below) = pages.iter().find(|&&k| k > deepest) {
        return Err(format!(
            "it touched the stack page {below} pages below the start, under the page the frame of {:#x} bytes ends in ({deepest} below)",
            made.sp_before - target
        ));
    }
    let top = limit.min(entry_page);
    let mut page = target_page;
    while page + PAGE <= top {
        let k = (reference - page) / PAGE;
        if !pages.contains(&k) {
            return Err(format!(
                "it never touched the stack page {k} pages below the start, which lies under the stack limit and above the frame's end: the pages touched were {pages:?}"
            ));
        }
        page += PAGE;
    }
    Ok(())
}

fn returned(made: &Made) -> Result<(), String> {
    match &made.report.ending {
        RunEnding::Returned => Ok(()),
        other => Err(format!("it did not return: {other}")),
    }
}

/// The identity of a probe role over its runs.
fn probe_identity(kind: &CrtHelperKind, made: &Made, size: u64, wide: bool) -> Result<(), String> {
    returned(made)?;
    let width: u64 = if wide { 8 } else { 4 };
    let delta = made.report.observed.sp_delta.unwrap_or(0);
    let limit = made.report.inputs.stack_limit;
    let target = match kind {
        CrtHelperKind::StackProbe => {
            if delta != 0 {
                return Err(format!(
                    "it moved the stack pointer by {delta:#x}; a balanced probe leaves it"
                ));
            }
            made.sp_before - size
        }
        // An alloca probe's new frame ends at the return address it leaves
        // under the new stack pointer.
        CrtHelperKind::AllocaProbe => {
            if delta != -(size as i64) {
                return Err(format!(
                    "it moved the stack pointer by {delta:#x}, not down by the size {size:#x}"
                ));
            }
            made.sp_before - size - width
        }
        CrtHelperKind::AllocaProbeAligned { align } => {
            let after = (made.sp_before as i64 + delta) as u64;
            let wanted = made.sp_before - size;
            let align = u64::from(*align);
            if after > made.sp_before {
                // Up, not down (a fuzz finding: the message below used to
                // subtract past zero here).
                return Err(format!(
                    "it moved the stack pointer by {delta:#x}, up: an aligning probe moves it down by the size rounded to a multiple of {align}"
                ));
            }
            if !after.is_multiple_of(align) || after > wanted || wanted - after >= align {
                return Err(format!(
                    "it left the stack pointer {:#x} below the start for a size of {size:#x}: not the size rounded down to a multiple of {align}",
                    made.sp_before - after
                ));
            }
            after.saturating_sub(width)
        }
        _ => unreachable!("only the probe roles are judged here"),
    };
    probe_pages(made, target, limit, wide)
}

/// The contract over the runs that returned: the first breach.
fn breach(made: &[Made], abi: &HelperAbi, wide: bool) -> Option<(usize, String)> {
    made.iter()
        .enumerate()
        .filter(|(_, m)| !m.recorded_only && m.report.ending == RunEnding::Returned)
        .find_map(|(i, m)| {
            let o = &m.report.observed;
            let extra = GprSet(o.clobbered.0 & !abi.may_clobber.0);
            if extra != GprSet::EMPTY {
                return Some((
                    i,
                    format!(
                        "the run `{}` changed {:?}, which the contract does not let it",
                        m.report.inputs.label,
                        extra.names(wide)
                    ),
                ));
            }
            if o.direction_set {
                return Some((
                    i,
                    format!(
                        "the run `{}` returned with the direction flag set",
                        m.report.inputs.label
                    ),
                ));
            }
            if o.caller_frame_written {
                return Some((
                    i,
                    format!(
                        "the run `{}` wrote at or above the stack pointer before the call: the caller's frame",
                        m.report.inputs.label
                    ),
                ));
            }
            None
        })
}

fn verdict(
    kind: CrtHelperKind,
    wide: bool,
    exit: HelperExit,
    made: Vec<Made>,
) -> CertificateOutcome {
    let abi = contract(&kind, wide, exit);
    let found = breach(&made, &abi, wide);
    let runs: Vec<CertificateRun> = made.into_iter().map(|m| m.report).collect();
    let effect = match found {
        Some((i, why)) => Effect::Refuted {
            observed: runs[i].observed.clone(),
            contract: abi,
            why,
            runs,
        },
        None => Effect::Observed { abi, runs },
    };
    CertificateOutcome::Certified { kind, effect }
}

/// The body did not behave as the role on the run `run`.
fn not_the_role(run: &str, why: String, made: Vec<Made>) -> CertificateOutcome {
    CertificateOutcome::Refused {
        refusal: CertificateRefusal {
            run: run.to_string(),
            why,
            runs: made.into_iter().map(|m| m.report).collect(),
        },
    }
}

/// The cookie the runs lay: the global's address, the value, and where the
/// value came from.
pub(super) fn cookie(parsed: &ParsedImage<'_>) -> Result<(u64, u64, &'static str), String> {
    let image = parsed.image();
    let wide = image.is_64_bit();
    let va = match read_pe_load_config(image) {
        Ok(Some(config)) => config.security_cookie_va,
        Ok(None) => None,
        Err(error) => return Err(format!("the load config cannot be read: {error:#}")),
    }
    .filter(|&va| va != 0)
    .ok_or_else(|| "the image states no SecurityCookie".to_string())?;
    let width = if wide { 8 } else { 4 };
    let initial = va
        .checked_sub(image.base())
        .and_then(|rva| usize::try_from(rva).ok())
        .and_then(|rva| {
            crate::work_meter::image(image)
                .get(rva..rva.checked_add(width)?)
                .map(|b| b.into_owned())
        })
        .map(|bytes| {
            let mut word = [0u8; 8];
            word[..width].copy_from_slice(&bytes[..width]);
            u64::from_le_bytes(word)
        });
    Ok(match initial {
        Some(k) if wide && k != 0 && k >> 48 == 0 => (va, k, "image"),
        Some(k) if !wide && k != 0 => (va, k, "image"),
        _ if wide => (va, DEFAULT_COOKIE_64, "default"),
        _ => (va, DEFAULT_COOKIE_32, "default"),
    })
}

/// x64: the `.pdata` function that holds the body's entry, as virtual
/// addresses `[begin, end)`: the check's own code by the image's word.
fn own_extent(parsed: &ParsedImage<'_>, runner: &Runner<'_, '_, '_>) -> Option<(u64, u64)> {
    if !runner.wide {
        return None;
    }
    let rva = runner.entry_rva();
    let table = parsed.exception_directory().ok()?;
    // A linear search: once per cookie certificate, and right on a table
    // that is not sorted.
    let function = table.iter().find(|f| f.begin <= rva && rva < f.end)?;
    let base = parsed.image().base();
    Some((
        base.saturating_add(u64::from(function.begin)),
        base.saturating_add(u64::from(function.end)),
    ))
}

/// The listed ending a run stopped at, as the failure report's exit.
fn listed_exit(sandbox: &Sandbox<'_>, made: &Made) -> Option<HelperExit> {
    let listed = sandbox.listed_ending(&made.run)?;
    Some(match listed {
        ListedEnding::ProcessorFeatureTest => HelperExit::Unresolved {
            reached: match &made.report.ending {
                RunEnding::Import { name, .. } => name.clone(),
                other => other.to_string(),
            },
        },
        ListedEnding::FastFail | ListedEnding::RaiseFailFast => HelperExit::NoReturnObserved {
            ending: made.report.ending.clone(),
        },
    })
}

/// The failure report a cookie check's mismatch run left for, judged by
/// the rest of that run (ruling C): observed at a listed ending, by name
/// with the stop named at any other.
fn failure_report(
    runner: &Runner<'_, '_, '_>,
    exit: Option<HelperExit>,
    ending: &RunEnding,
    run: CertificateRun,
) -> FailureReport {
    let identity = Identity {
        tier: Tier::Inferred,
        decided_by: IdentitySource::MismatchTarget {
            checker_rva: runner.entry_rva(),
        },
    };
    let kind = CrtHelperKind::ReportGsFailure;
    let effect = match exit {
        Some(exit) => Effect::Observed {
            abi: contract(&kind, runner.wide, exit),
            runs: vec![run],
        },
        None => Effect::ByName {
            abi: contract(
                &kind,
                runner.wide,
                HelperExit::Unresolved {
                    reached: ending.to_string(),
                },
            ),
        },
    };
    FailureReport { identity, effect }
}

/// What a probe role promises of the state it hands an import on a tail
/// `jmp` (review C1): the body is a **pure stub** (no register outside
/// the contract's `may_clobber` changed before the jump), and the size in
/// `eax`/`rax` is the role's: unchanged for `StackProbe` and
/// `AllocaProbe`; for `AllocaProbeAligned{a}`, grown so that the stack the
/// import leaves, `eax` below the stack pointer before the call, is the
/// size rounded down to a multiple of `a` — judged as the in-image case
/// is.
fn at_the_jump(kind: &CrtHelperKind, made: &Made, size: u64, wide: bool) -> Result<(), String> {
    let o = &made.report.observed;
    let may = contract(kind, wide, HelperExit::Returns).may_clobber;
    let extra = GprSet(o.clobbered.0 & !may.0);
    if extra != GprSet::EMPTY {
        return Err(format!(
            "it changed {:?} before the tail jump through the import: no pure stub of the role",
            extra.names(wide)
        ));
    }
    let mask = if wide { u64::MAX } else { 0xFFFF_FFFF };
    let eax = made.run.registers[0] & mask;
    match kind {
        CrtHelperKind::StackProbe | CrtHelperKind::AllocaProbe if eax != size => Err(format!(
            "at the tail jump the size register is {eax:#x}, not the size {size:#x}: the role's input is not what the import is handed"
        )),
        CrtHelperKind::AllocaProbeAligned { align } => {
            let align = u64::from(*align);
            let wanted = made.sp_before - size;
            match made.sp_before.checked_sub(eax) {
                Some(after)
                    if after.is_multiple_of(align) && after <= wanted && wanted - after < align =>
                {
                    Ok(())
                }
                _ => Err(format!(
                    "at the tail jump the size register is {eax:#x}: the stack the import leaves is not the size {size:#x} rounded down to a multiple of {align}"
                )),
            }
        }
        _ => Ok(()),
    }
}

/// A probe role's runs: each judged by [`probe_identity`], unless the
/// first left by a tail `jmp` through an import, in which case every run
/// must have left through that import, writing nothing of the caller's
/// frame, and the kind is [`CertificateOutcome::Inferred`].
fn probe_runs(
    runner: &Runner<'_, '_, '_>,
    kind: CrtHelperKind,
    plans: Vec<(Plan, u64)>,
) -> Result<CertificateOutcome, Stop> {
    let wide = runner.wide;
    let mut made: Vec<Made> = Vec::new();
    let mut via: Option<String> = None;
    for (plan, size) in plans {
        let one = runner.run(&plan)?;
        let tail = runner.tail_jump(&one);
        let judged = match (made.is_empty(), &via, tail) {
            (true, _, Some(import)) => {
                via = Some(import);
                at_the_jump(&kind, &one, size, wide)
            }
            (false, Some(first), tail) if tail.as_ref() == Some(first) => {
                at_the_jump(&kind, &one, size, wide)
            }
            (false, Some(first), _) => Err(format!(
                "the first run left by a tail jmp through {first}, and this one ended as {}",
                one.report.ending
            )),
            _ => probe_identity(&kind, &one, size, wide),
        };
        let judged = judged.and_then(|()| match via {
            Some(_) if one.report.observed.caller_frame_written => Err(
                "it wrote at or above the stack pointer before the call (the caller's frame) before leaving through the import".to_string(),
            ),
            _ => Ok(()),
        });
        made.push(one);
        if let Err(why) = judged {
            return Ok(not_the_role(&plan.label, why, made));
        }
    }
    Ok(match via {
        Some(import) => CertificateOutcome::Inferred {
            effect: Effect::ByName {
                abi: contract(
                    &kind,
                    wide,
                    HelperExit::TransfersToImport {
                        import: import.clone(),
                    },
                ),
            },
            kind,
            reached: import,
            runs: made.into_iter().map(|m| m.report).collect(),
        },
        None => verdict(kind, wide, HelperExit::Returns, made),
    })
}

/// The most anchor sizes one probe candidate is run with besides the
/// role's own (task R22 §3.4): its four largest distinct sizes of at most
/// [`LARGEST_ANCHOR_SIZE`].
pub(crate) const ANCHOR_SIZES_PER_CANDIDATE: usize = 4;
/// The largest anchor size a probe candidate is run with (1 MiB): the
/// stack's reservation is 2 MiB. A larger size is not run.
pub(crate) const LARGEST_ANCHOR_SIZE: u64 = 0x10_0000;

pub(super) fn certify(
    parsed: &ParsedImage<'_>,
    rva: u32,
    kind: CrtHelperKind,
    anchor_sizes: &[u64],
    cancel: Option<&CancelProbe>,
) -> Result<CertificateOutcome, Cancelled> {
    if let CrtHelperKind::GsHandlerCheck(_) = kind {
        return Ok(CertificateOutcome::NotRun {
            reason: "a language handler is not run: its kind comes through the handler shape (task R22 S3)".to_string(),
            cause: NotRunCause::NotRunnable,
        });
    }
    let image = parsed.image();
    let wide = image.is_64_bit();
    let imports = parsed.imports_with_notes().ok().map(|(imports, _)| imports);
    let sandbox = match Sandbox::new(image, imports) {
        Ok(sandbox) => sandbox,
        Err(error) => {
            return Ok(CertificateOutcome::NotRun {
                reason: format!("the sandbox cannot be laid: {error:?}"),
                cause: sandbox_limit(&error),
            });
        }
    };
    let checkpoint = Checkpoint::new(cancel);
    let runner = Runner {
        sandbox: &sandbox,
        entry: image.base() + u64::from(rva),
        wide,
        checkpoint: &checkpoint,
    };
    match certify_with(&runner, parsed, kind, anchor_sizes) {
        Ok(outcome) => Ok(outcome),
        Err(stop) => stop.into(),
    }
}

/// The anchor sizes a probe candidate is run with: distinct, at most
/// [`LARGEST_ANCHOR_SIZE`], not one of the role's own sizes, the
/// [`ANCHOR_SIZES_PER_CANDIDATE`] largest.
fn anchor_runs(anchor_sizes: &[u64], own: &[u64]) -> Vec<u64> {
    let mut sizes: Vec<u64> = anchor_sizes
        .iter()
        .copied()
        .filter(|&n| n > 0 && n <= LARGEST_ANCHOR_SIZE && !own.contains(&n))
        .collect();
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    sizes.dedup();
    sizes.truncate(ANCHOR_SIZES_PER_CANDIDATE);
    sizes
}

fn certify_with(
    runner: &Runner<'_, '_, '_>,
    parsed: &ParsedImage<'_>,
    kind: CrtHelperKind,
    anchor_sizes: &[u64],
) -> Result<CertificateOutcome, Stop> {
    let wide = runner.wide;
    let mut made: Vec<Made> = Vec::new();
    match &kind {
        CrtHelperKind::StackProbe | CrtHelperKind::AllocaProbe => {
            let sizes: &[u64] = if kind == CrtHelperKind::StackProbe {
                &STACK_PROBE_SIZES
            } else {
                &ALLOCA_PROBE_SIZES
            };
            // A balanced probe's large size, and each anchor size, run with
            // the stack limit under the frame's end: what is observed is
            // the registers and the stack pointer, with no page to probe
            // for an anchor size (task R22 §3.4), so a 1 MiB frame needs
            // no 1 MiB of pages.
            let limit_under = |size: u64| {
                let below = (runner.sandbox.start_top() - size) & !(PAGE - 1);
                below - PAGE
            };
            let mut plans: Vec<(Plan, u64)> = sizes
                .iter()
                .enumerate()
                .map(|(i, &size)| {
                    let mut plan = Plan::new(format!("size {size:#x}"), vec![(0, size)]);
                    if kind == CrtHelperKind::StackProbe && i == sizes.len() - 1 {
                        plan.stack_limit = Some(limit_under(size));
                        plan.label = format!("size {size:#x}, stack limit under it");
                    }
                    (plan, size)
                })
                .collect();
            for size in anchor_runs(anchor_sizes, sizes) {
                let mut plan = Plan::new(format!("anchor size {size:#x}"), vec![(0, size)]);
                if kind == CrtHelperKind::StackProbe {
                    plan.stack_limit = Some(limit_under(size));
                    plan.label = format!("anchor size {size:#x}, stack limit under it");
                }
                plans.push((plan, size));
            }
            probe_runs(runner, kind, plans)
        }
        CrtHelperKind::AllocaProbeAligned { align } => {
            if !matches!(align, 8 | 16) {
                return Err(Stop::NotRun(
                    format!("no aligned probe role aligns to {align}: the roles are 8 and 16"),
                    NotRunCause::NotRunnable,
                ));
            }
            let mut plans: Vec<(Plan, u64)> = ALIGNED_PROBE_RUNS
                .iter()
                .map(|&(size, bias)| {
                    let mut plan = Plan::new(
                        format!("size {size:#x}, stack pointer {bias} below the start"),
                        vec![(0, size)],
                    );
                    plan.bias = bias;
                    (plan, size)
                })
                .collect();
            let own: Vec<u64> = ALIGNED_PROBE_RUNS.iter().map(|&(size, _)| size).collect();
            for size in anchor_runs(anchor_sizes, &own) {
                plans.push((
                    Plan::new(format!("anchor size {size:#x}"), vec![(0, size)]),
                    size,
                ));
            }
            probe_runs(runner, kind, plans)
        }
        CrtHelperKind::SecurityCheckCookie => {
            let (va, k, source) =
                cookie(parsed).map_err(|why| Stop::NotRun(why, NotRunCause::MissingInput))?;
            let mut a = Plan::new("cookie matches", vec![(1, k)]);
            a.cookie = Some((va, k, source));
            let one = runner.run(&a)?;
            let judged = returned(&one).and_then(|()| match one.report.observed.sp_delta {
                Some(0) => Ok(()),
                other => Err(format!(
                    "it returned with the stack pointer moved by {other:?}"
                )),
            });
            made.push(one);
            if let Err(why) = judged {
                return Ok(not_the_role(&a.label, why, made));
            }
            let mut b = Plan::new("cookie mismatches", vec![(1, k ^ 1)]);
            b.cookie = Some((va, k, source));
            let one = runner.run(&b)?;
            // A run stopped by a limit of the sandbox showed no mismatch
            // path: no verdict (review I1; PE0335 and partial, I2).
            if let RunEnding::Limit { .. } = &one.report.ending {
                let ending = one.report.ending.clone();
                made.push(one);
                return Ok(not_the_role(
                    &b.label,
                    format!(
                        "a mismatched cookie's run {ending}, a limit of the sandbox: where the check goes on a mismatch was not seen"
                    ),
                    made,
                ));
            }
            let exit = listed_exit(runner.sandbox, &one);
            let target = runner.leaves_for(&made[0].run, &one.run, own_extent(parsed, runner));
            let ending = one.report.ending.clone();
            let report = one.report.clone();
            made.push(one);
            let on_mismatch = match (&ending, target, exit) {
                (RunEnding::Returned, ..) => {
                    return Ok(not_the_role(
                        &b.label,
                        "a mismatched cookie returned to the caller".to_string(),
                        made,
                    ));
                }
                // Ruling C: the check is certified once its mismatch arm has
                // left it for a local function that never came back; the
                // function is judged by the rest of the run.
                (_, Some(rva), exit) => MismatchPath::TransfersTo {
                    rva,
                    ending: ending.clone(),
                    report: Box::new(failure_report(runner, exit, &ending, report)),
                },
                (_, None, Some(_)) => MismatchPath::Ends(ending),
                (_, None, None) => {
                    return Ok(not_the_role(
                        &b.label,
                        format!(
                            "a mismatched cookie neither left the check for a local function that did not come back nor reached a listed ending: the run ended as {ending}"
                        ),
                        made,
                    ));
                }
            };
            if wide {
                let high = k | (0xFFFF << 48);
                let mut c = Plan::new(
                    "cookie with its top 16 bits set (recorded, not judged)",
                    vec![(1, high)],
                );
                c.cookie = Some((va, high, source));
                c.recorded_only = true;
                made.push(runner.run(&c)?);
            }
            Ok(verdict(
                kind,
                wide,
                HelperExit::ReturnsUnlessCookieMismatch {
                    cookie_va: va,
                    on_mismatch,
                },
                made,
            ))
        }
        CrtHelperKind::ReportGsFailure => {
            let cookie = cookie(parsed).ok();
            let k = cookie.map_or(
                if wide {
                    DEFAULT_COOKIE_64
                } else {
                    DEFAULT_COOKIE_32
                },
                |(_, k, _)| k,
            );
            let mut plan = Plan::new("failure reported", vec![(1, k ^ 1)]);
            plan.cookie = cookie;
            let one = runner.run(&plan)?;
            let exit = listed_exit(runner.sandbox, &one);
            let ending = one.report.ending.clone();
            made.push(one);
            match exit {
                Some(exit) => Ok(verdict(kind, wide, exit, made)),
                None => Ok(not_the_role(
                    &plan.label,
                    format!("the run ended as {ending}, which is not a listed ending"),
                    made,
                )),
            }
        }
        CrtHelperKind::GsHandlerCheck(_) => Err(Stop::NotRun(
            "a language handler is not run (task R22 S3)".to_string(),
            NotRunCause::NotRunnable,
        )),
    }
}

#[cfg(test)]
mod tests;
