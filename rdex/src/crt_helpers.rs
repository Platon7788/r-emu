//! Statically linked CRT helpers, by role and by behaviour — task R22.
//!
//! [`crt_helpers`] answers an image's helpers (slices S2 and S3): anchors
//! propose bodies (`crt_helpers/anchors.rs`), names name them
//! (`crt_helpers/names.rs`), each body is certified (`certificate.rs`), the
//! GS handlers come through their shape (`handlers.rs`), and the answer is
//! assembled by a precedence (`answer.rs`), with every limit reached a
//! [`CrtHelpersPartialReason`] and a coded finding (`PE0332`..`PE0335`).
//! [`certify_at`] runs the behavioural certificate of a role on the body at
//! an address (S0b; the runs and the rules are `certificate.rs`'s module
//! doc), and answers whether the body plays the role
//! ([`CertificateOutcome`]) and with which effect ([`Effect`]); the oracle
//! (`tests/crt_helpers_oracle.rs`) holds both to the PDBs (review M1).
//!
//! # The contracts, as fixed by S0b's observations
//!
//! Over every PDB-named body of System32, SysWOW64, the kernel images and
//! the fixtures that certified (the oracle prints the union per role):
//!
//! | role | may change | stack pointer | exit |
//! |---|---|---|---|
//! | `StackProbe` | nothing (x64 `__chkstk` saves and restores `r10`, `r11`) | balanced | returns |
//! | `AllocaProbe`, `AllocaProbeAligned{8,16}` | `eax` | down by `eax` (then aligned) | returns |
//! | `SecurityCheckCookie` | x64 `rcx` (`rol(K, 16)` on every run), x86 nothing | balanced | returns unless the cookie mismatches |
//! | `ReportGsFailure` | (never returns on a run) | — | `int 29h` code 2, or `Unresolved` at `IsProcessorFeaturePresent(23)` or at the stop its run reached |
//!
//! Two of these correct what the role's documentation leads one to expect:
//! the x64 cookie check **changes `rcx`** (it is left `rol(K, 16)` by the
//! check's top-16-bits test; "preserves everything but the flags" is
//! wrong), and an alloca probe may write below the stack pointer it was
//! called with (its own scratch, and the return address it moves) but
//! **nothing at or above it** — not "its only write in the new region is
//! the return address", which the CRT probe's own scratch push breaks.
//! That rule holds for every role at both widths: on x64 the 32-byte home
//! area above the return address counts as the caller's frame, so a helper
//! that spills its arguments there (a debug-CRT or MinGW variant) is
//! refuted. That is stricter than the x64 convention, which gives the
//! callee its home area, and was chosen so that no write outside the role's
//! own region is believed (review M12; no measured body spills there).
//!
//! # The cookie check and its failure report (ruling C, 2026-10-23)
//!
//! The check's certificate ends where its mismatch run **leaves the check**:
//! by a `jmp` or a `call` that does not come back, into a local function F
//! (the failure report), without returning to the caller. The check is
//! certified on that, whatever F then does. F is judged by the rest of the
//! same run ([`FailureReport`]): a fast fail or `RaiseFailFastException`
//! makes its exit [`HelperExit::NoReturnObserved`], the processor feature
//! test [`HelperExit::Unresolved`], both with an observed effect; any other
//! stop (an import outside the list, a write to the image's data, a fault)
//! leaves F's identity inferred from being the check's mismatch target and
//! its effect [`Effect::ByName`], with the stop named. The Windows build's
//! own `gs_report` is that last case: it captures the context into `.data`
//! and through `RtlCaptureContext`, which no run models.
//!
//! A probe whose runs all leave by a tail `jmp` through one import (SysWOW64
//! kernelbase's `_alloca_probe_8`/`_16` go on to `ntdll!_alloca_probe`) is
//! [`CertificateOutcome::Inferred`]: the role is the import's to play, which
//! no run follows, so the effect is the role's contract by name and the
//! import is named.
//!
//! # What the answer will be
//!
//! For each CRT helper **role** an image calls — a kind is a role, not a
//! name: MSVC's `__chkstk` and MinGW's `___chkstk_ms` play one role — where
//! its body is (in the image, with the thunks that lead to it, or an import
//! slot), what decided the kind ([`Identity`]), and where the call's effect
//! on the caller's state comes from ([`Effect`]). A candidate considered and
//! not confirmed is answered with its refusal ([`CrtHelperCandidate`]),
//! never dropped; "not searched" is [`CrtHelpers::partial`], never an empty
//! list.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use crate::cancel::{CancelProbe, Cancelled, Checkpoint};
use crate::diagnostics::{
    CRT_HELPER_CANDIDATE_REFUSED, CRT_HELPER_CERTIFICATE_BUDGET, CRT_HELPER_NAME_DISAGREES,
    Diagnostics, Refusal,
};
use crate::evidence::Tier;
use crate::function_map::FunctionMap;
use crate::parsed_image::ParsedImage;
use crate::pe_exception::HandlerKind;
use crate::pe_exports::PeExportTarget;
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport};

mod anchors;
mod answer;
mod bodies;
mod certificate;
mod frames;
mod handlers;
mod host_checked;
mod names;
mod x87;

pub use frames::{
    CxxContext, FrameEffect, FrameEntry, FrameHandler, FrameHelper, x64_cxx_func_info_in,
    x86_cxx_frame_in, x86_cxx_frame_with,
};
pub use x87::{X87Effect, X87Function, X87Helper, X87Observed, X87Role};

/// The role a CRT helper plays. The names each role is known by (MSVC,
/// MinGW, libgcc, ntdll's exports) are documentation and the oracle's
/// table, never an identification source here.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrtHelperKind {
    /// A balanced stack probe: touches the pages of a frame of `rax`/`eax`
    /// bytes and returns with the stack pointer unchanged (MSVC x64
    /// `__chkstk`, MinGW `___chkstk_ms`).
    StackProbe,
    /// A probe that moves the stack pointer down by `eax` bytes (MSVC x86
    /// `_chkstk`/`_alloca_probe`).
    AllocaProbe,
    /// [`AllocaProbe`](Self::AllocaProbe) that also aligns the new stack
    /// pointer (`_alloca_probe_8`, `_alloca_probe_16`).
    AllocaProbeAligned {
        /// The alignment, 8 or 16.
        align: u8,
    },
    /// The `/GS` cookie check (`__security_check_cookie`).
    SecurityCheckCookie,
    /// The `/GS` failure report the check transfers to on a mismatch
    /// (`__report_gsfailure`).
    ReportGsFailure,
    /// One of the `__GSHandlerCheck*` language handlers.
    GsHandlerCheck(HandlerKind),
}

impl fmt::Display for CrtHelperKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CrtHelperKind::StackProbe => f.write_str("StackProbe"),
            CrtHelperKind::AllocaProbe => f.write_str("AllocaProbe"),
            CrtHelperKind::AllocaProbeAligned { align } => {
                write!(f, "AllocaProbeAligned{{{align}}}")
            }
            CrtHelperKind::SecurityCheckCookie => f.write_str("SecurityCheckCookie"),
            CrtHelperKind::ReportGsFailure => f.write_str("ReportGsFailure"),
            CrtHelperKind::GsHandlerCheck(kind) => write!(f, "GsHandlerCheck({kind:?})"),
        }
    }
}

/// What [`crt_helpers`] and [`certify_at`] are asked to use. Fields are
/// private; set them with the builders.
#[derive(Clone, Default)]
pub struct CrtHelperOptions {
    cancel: Option<CancelProbe>,
    symbols: Option<Arc<dyn Fn(u64) -> Option<String> + Send + Sync>>,
    ignore_image_names: bool,
    symbol_list: Option<Arc<[(u64, String)]>>,
}

impl fmt::Debug for CrtHelperOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrtHelperOptions")
            .field("cancel", &self.cancel.is_some())
            .field("symbols", &self.symbols.is_some())
            .field(
                "symbol_list",
                &self.symbol_list.as_ref().map(|list| list.len()),
            )
            .field("ignore_image_names", &self.ignore_image_names)
            .finish()
    }
}

impl CrtHelperOptions {
    /// No cancel probe, no symbols, the image's own names used.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Asked between units of work; `true` ends the call with [`Cancelled`].
    #[must_use]
    pub fn with_cancel(mut self, probe: CancelProbe) -> Self {
        self.cancel = Some(probe);
        self
    }

    /// The caller's symbols: a virtual address to the name of a symbol that
    /// **starts** at that address (a PDB is one source), never the nearest
    /// one before it: the answer asks at interior entries too (the
    /// boundaries of the anchor scan), where a nearest-preceding resolver
    /// would name, say, the block after a check's `ret` as the check itself
    /// (review M8). A name decides a kind only as a name; the effect is
    /// still observed.
    #[must_use]
    pub fn with_symbols(
        mut self,
        symbols: Arc<dyn Fn(u64) -> Option<String> + Send + Sync>,
    ) -> Self {
        self.symbols = Some(symbols);
        self
    }

    /// Every symbol the [`with_symbols`](Self::with_symbols) resolver
    /// answers, as `(virtual address, name)`, the name the resolver gives
    /// there (a PDB's publics and procedures, say). With it the answer asks
    /// the resolver at the function map's starts, the exports, and every
    /// listed address in code whose listed name is a role's, and need not
    /// decode the code to find the entries it would otherwise ask at; the
    /// anchor scan then decodes only what its sites need (task R22 S4b).
    /// Without it, the scan decodes every run of the code whole to find
    /// those entries. The list chooses where to ask; the resolver still
    /// names, so **a list without [`with_symbols`](Self::with_symbols) is
    /// ignored** (review M-3). A listed `__imp_` name, an address that is an
    /// import slot, and an address outside the bytes the image holds in an
    /// executable section are not asked. The list is walked once per call,
    /// the cancel probe asked as it goes; its length is the caller's cost
    /// (review M-4).
    #[must_use]
    pub fn with_symbol_list(mut self, list: Arc<[(u64, String)]>) -> Self {
        self.symbol_list = Some(list);
        self
    }

    /// `true`: no name the image gives a helper itself is read (an export,
    /// an imported helper's import name), so every kind comes from an
    /// anchor and a certificate (the oracle's blind pass). What a body
    /// calls is its environment, not its identity: the import directory is
    /// still read to tell a listed ending when a run calls through it.
    #[must_use]
    pub fn ignore_image_names(mut self, ignore: bool) -> Self {
        self.ignore_image_names = ignore;
        self
    }

    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|probe| probe())
    }
}

/// Every CRT helper of one image, the candidates that were not confirmed,
/// and what was not searched.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CrtHelpers {
    /// The helpers, ascending by body (in-image RVA, then import slot).
    pub helpers: Vec<CrtHelper>,
    /// Anchored bodies that were not confirmed, each with its refusal.
    pub candidates: Vec<CrtHelperCandidate>,
    /// The x86 functions that take their operands in x87 registers, ordered
    /// as [`helpers`](Self::helpers).
    pub x87: Vec<X87Helper>,
    /// The x86 functions that set up or take down their caller's exception
    /// frame, ascending.
    pub frames: Vec<FrameHelper>,
    /// Why the answer is not the whole image's; empty when it is.
    pub partial: Vec<CrtHelpersPartialReason>,
    /// What was found along the way.
    pub diagnostics: Diagnostics,
}

impl CrtHelpers {
    /// The helper whose body, thunk or import slot is at `rva`.
    #[must_use]
    pub fn at(&self, rva: u32) -> Option<&CrtHelper> {
        self.helpers.iter().find(|helper| match &helper.body {
            HelperBody::InImage { rva: body, thunks } => *body == rva || thunks.contains(&rva),
            HelperBody::Imported { slot_rva, .. } => *slot_rva == rva,
        })
    }
}

/// Why a [`CrtHelpers`] answer does not cover the whole image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrtHelpersPartialReason {
    /// An anchor shape proposed more bodies than
    /// [`MAX_CRT_HELPER_CANDIDATES_PER_SHAPE`](crate::limits::MAX_CRT_HELPER_CANDIDATES_PER_SHAPE)
    /// (a quarter of it for [`AnchorShape::SmallN`]): those ranked past the
    /// cap were not certified (`PE0334`).
    CandidateCap {
        /// The shape.
        shape: AnchorShape,
        /// How many bodies it proposed.
        proposed: usize,
        /// How many were certified.
        kept: usize,
    },
    /// The certificates spent
    /// [`MAX_CRT_HELPER_STEPS_PER_IMAGE`](crate::limits::MAX_CRT_HELPER_STEPS_PER_IMAGE)
    /// instructions: the bodies left were not certified (`PE0334`).
    StepBudget {
        /// Instructions spent.
        spent: u64,
        /// Bodies not certified.
        bodies_left: usize,
    },
    /// The anchor scan reached
    /// [`MAX_CODE_SCAN_BYTES_PER_IMAGE`](crate::limits::MAX_CODE_SCAN_BYTES_PER_IMAGE):
    /// the code past it was not searched (`PE0334`).
    ScanBudget {
        /// Bytes decoded.
        decoded: u64,
    },
    /// A body's certificate reached a limit of the sandbox before a
    /// verdict (`PE0335`): its role is undetermined because of the limit,
    /// not because of anything it did. A missing input (no
    /// `SecurityCookie`) is not this: that answer is complete.
    CertificateBudget {
        /// The body.
        rva: u32,
        /// The role its certificate was run for.
        kind: CrtHelperKind,
        /// The limit.
        cause: RunLimit,
    },
}

/// One helper: where, which role, what decided it, and its effect.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CrtHelper {
    /// Where the body is.
    pub body: HelperBody,
    /// The role.
    pub kind: CrtHelperKind,
    /// What decided the kind.
    pub identity: Identity,
    /// Where the call's effect comes from.
    pub effect: Effect,
    /// How many anchor sites call it.
    pub anchor_sites: u32,
}

/// Where a helper's body is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HelperBody {
    /// In the image, with the `jmp` thunks that lead to it.
    InImage {
        /// The body's first instruction.
        rva: u32,
        /// Thunks that jump to the body.
        thunks: Vec<u32>,
    },
    /// Called through an import slot.
    Imported {
        /// The IAT slot.
        slot_rva: u32,
        /// The DLL the import names.
        library: String,
        /// The imported name.
        name: String,
    },
}

/// What decided a helper's kind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Identity {
    /// `Proven` from a name, `Inferred` from an anchor and a certificate.
    pub tier: Tier,
    /// The source.
    pub decided_by: IdentitySource,
}

/// The source of an [`Identity`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentitySource {
    /// A name the image or the caller's symbols give the body.
    Name {
        /// Where the name came from.
        source: CrtHelperNameSource,
        /// The name.
        name: String,
    },
    /// Anchor sites, confirmed by the certificate's runs.
    Anchor {
        /// The anchor's shape.
        shape: AnchorShape,
        /// How many sites.
        sites: u32,
    },
    /// A language handler's code shape.
    HandlerShape(ShapeEvidence),
    /// The local function a certified cookie check's mismatch run left the
    /// check for: the failure report (ruling C).
    MismatchTarget {
        /// The cookie check.
        checker_rva: u32,
    },
}

/// Where a name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrtHelperNameSource {
    /// The image's export table.
    ExportTable,
    /// The image's import directory.
    ImportDirectory,
    /// The caller's symbols.
    Symbols,
}

/// The call-site shapes that propose a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum AnchorShape {
    /// x64: `mov eax,N; call X; sub rsp,rax` in the prologue, bound to the
    /// unwind code that allocates N.
    AllocLarge,
    /// x86: `mov eax,N; call X; sub esp,eax`.
    ProbeThenSub,
    /// x86: `mov eax,N; call X` not followed by `sub esp,eax`.
    AllocaNoSub,
    /// Either of the probe shapes with `N < 0x1000`.
    SmallN,
    /// The `/GS` prologue's cookie read paired with the epilogue's check.
    CookieSlot,
    /// A call through an import slot whose name is a role's.
    ImportCall,
    /// A handler named by an `UNWIND_INFO`.
    HandlerRecord,
    /// No call site: the body's own name (an export or a caller's symbol)
    /// proposed the role (task R22 S4: a named body a sandbox limit kept
    /// from a verdict is a candidate of this shape, not of an anchor's).
    Named,
    /// No call site: the body starts by using an operand its caller left in
    /// the x87 register `ST0` (x86).
    X87Operand,
}

/// The evidence behind a handler's kind from its code shape.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShapeEvidence {
    /// rdex's built-in table of measured handler shapes.
    BuiltInTable {
        /// The toolset the shape was measured on.
        toolset: &'static str,
    },
}

/// Where a helper's effect on its caller comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Effect {
    /// Every run of the certificate lay inside the role's contract: observed
    /// on those runs, not proven for every input.
    #[non_exhaustive]
    Observed {
        /// The role's contract, with what the runs fixed (the mismatch
        /// path, the exit).
        abi: HelperAbi,
        /// The runs, with their inputs.
        runs: Vec<CertificateRun>,
    },
    /// No run: an imported body, or a handler. The role's contract,
    /// unverified.
    #[non_exhaustive]
    ByName {
        /// The role's contract.
        abi: HelperAbi,
    },
    /// A run left the role's contract. **No ABI is usable**: what was
    /// observed, and the contract it broke.
    #[non_exhaustive]
    Refuted {
        /// The first run outside the contract, as observed.
        observed: ObservedAbi,
        /// The contract it broke.
        contract: HelperAbi,
        /// What broke it, in a sentence.
        why: String,
        /// The runs.
        runs: Vec<CertificateRun>,
    },
}

impl Effect {
    /// Whether a consumer may use this effect: [`Observed`](Self::Observed)
    /// and [`ByName`](Self::ByName), never [`Refuted`](Self::Refuted).
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.usable_abi().is_some()
    }

    /// The ABI a consumer may use: an [`Observed`](Self::Observed) or a
    /// [`ByName`](Self::ByName) effect's; never a
    /// [`Refuted`](Self::Refuted) one's.
    #[must_use]
    pub fn usable_abi(&self) -> Option<&HelperAbi> {
        match self {
            Effect::Observed { abi, .. } | Effect::ByName { abi } => Some(abi),
            Effect::Refuted { .. } => None,
        }
    }
}

/// A set of general registers: bit `n` is register `n` in encoding order
/// (`rax`, `rcx`, `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8`..`r15`),
/// the convention `frame_facts` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GprSet(pub u16);

impl GprSet {
    /// No register.
    pub const EMPTY: GprSet = GprSet(0);
    /// `rax` (`eax`).
    pub const RAX: GprSet = GprSet(1 << 0);
    /// `rcx` (`ecx`).
    pub const RCX: GprSet = GprSet(1 << 1);
    /// Every register but the stack pointer.
    pub const ALL_BUT_SP: GprSet = GprSet(!(1 << 4));

    /// Whether register `n` is in the set.
    #[must_use]
    pub fn contains(self, n: u8) -> bool {
        n < 16 && self.0 & (1 << n) != 0
    }

    /// Whether every register of `self` is in `other`.
    #[must_use]
    pub fn is_subset(self, other: GprSet) -> bool {
        self.0 & !other.0 == 0
    }

    /// The registers' names at a width (`rax`.. or `eax`..), in encoding
    /// order.
    #[must_use]
    pub fn names(self, wide: bool) -> Vec<&'static str> {
        const WIDE: [&str; 16] = [
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15",
        ];
        const NARROW: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
        (0..16u8)
            .filter(|&n| self.contains(n))
            .map(|n| {
                if wide {
                    WIDE[n as usize]
                } else {
                    NARROW.get(n as usize).copied().unwrap_or("r?")
                }
            })
            .collect()
    }
}

/// What a call does to the stack pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpEffect {
    /// Back where it was before the call.
    Balanced,
    /// Down by the register's value (`eax` for an alloca probe), then
    /// rounded down to `align` when there is one.
    DownByRegister {
        /// The register's number in encoding order.
        register: u8,
        /// The alignment the new stack pointer is rounded down to.
        align: Option<u8>,
    },
}

/// Which stack pages a call touches, beside its own frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StackTouch {
    /// Nothing below its own frame, and nothing of the caller's.
    OwnFrame,
    /// Every page between the stack limit (or its entry page, if higher)
    /// and the end of the size asked for, in descending order and nothing
    /// below it; nothing of the caller's frame is written.
    ProbesDescending,
}

/// How a call ends.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HelperExit {
    /// It returns.
    Returns,
    /// It did not return on the listed runs: it reached `ending` (a
    /// fast fail, or `RaiseFailFastException`).
    NoReturnObserved {
        /// The ending reached.
        ending: RunEnding,
    },
    /// The runs stopped where the path on is not known: at the processor
    /// feature test, whose `FALSE` path was never taken.
    Unresolved {
        /// What it reached (`library!function`).
        reached: String,
    },
    /// It returns when the cookie matches the global at `cookie_va`, and
    /// takes `on_mismatch` when it does not.
    ReturnsUnlessCookieMismatch {
        /// The global the cookie is compared with.
        cookie_va: u64,
        /// What a mismatch does.
        on_mismatch: MismatchPath,
    },
    /// A language handler's disposition (not run).
    HandlerDisposition,
    /// It leaves by a tail `jmp` through an import, which no run follows:
    /// what the call does is the import's.
    TransfersToImport {
        /// `library!function`.
        import: String,
    },
}

/// What a cookie check does on a mismatch.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MismatchPath {
    /// It leaves the check for the local function at `rva` (the failure
    /// report) and does not come back.
    TransfersTo {
        /// The function.
        rva: u32,
        /// Where the run stopped.
        ending: RunEnding,
        /// The function, judged by the rest of the run.
        report: Box<FailureReport>,
    },
    /// It reached a listed ending itself.
    Ends(RunEnding),
}

/// The failure report a cookie check's mismatch run went to, judged by the
/// rest of that run (ruling C): its identity is
/// [`IdentitySource::MismatchTarget`], `Inferred`; its effect is
/// [`Effect::Observed`] when the run reached a listed ending (the exit is
/// [`HelperExit::NoReturnObserved`] or, at the processor feature test,
/// [`HelperExit::Unresolved`]), and [`Effect::ByName`] with
/// [`HelperExit::Unresolved`] naming the stop otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FailureReport {
    /// What decided its kind.
    pub identity: Identity,
    /// Its effect.
    pub effect: Effect,
}

/// A role's contract: what a call may do to its caller's state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HelperAbi {
    /// The registers it reads as inputs.
    pub reads: GprSet,
    /// The registers it may change (beside the flags).
    pub may_clobber: GprSet,
    /// Whether it may change the status flags.
    pub flags_clobbered: bool,
    /// What it does to the stack pointer.
    pub sp: SpEffect,
    /// How it ends.
    pub exit: HelperExit,
    /// Which stack pages it touches.
    pub stack_touch: StackTouch,
}

/// How one certificate run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunEnding {
    /// It returned to the run's caller.
    Returned,
    /// `int 29h` (`__fastfail`) with its code (`rcx`/`ecx`).
    FastFail {
        /// The fast-fail code.
        code: u64,
    },
    /// Another interrupt or a system call.
    Interrupt {
        /// The vector.
        vector: u64,
        /// `rcx`/`ecx` when it was raised.
        code: u64,
    },
    /// A call through an import, which no run follows.
    Import {
        /// `library!function`.
        name: String,
        /// Its first argument.
        first_argument: u64,
    },
    /// A fault, or a tripwire: what the body did that the sandbox stops
    /// (a write outside the stack, a fetch outside the code), in the
    /// sandbox's sentence.
    Stopped(String),
    /// A limit of the sandbox, not anything the body did: the run was not
    /// seen to its end, so it is no verdict on the body (`PE0335`, and the
    /// answer is partial).
    Limit {
        /// Which limit.
        limit: RunLimit,
        /// The sandbox's sentence.
        why: String,
    },
}

/// A limit of the sandbox that ended a run, or kept a certificate from
/// running: nothing the body did (task R22 fix round 1, review I2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RunLimit {
    /// The run executed `MAX_CERTIFICATE_STEPS` instructions.
    Steps,
    /// The run mapped `MAX_CERTIFICATE_PAGES` pages.
    Pages,
    /// The sandbox had no room: it, or a page a run needed, could not be
    /// laid or mapped.
    Room,
    /// A checked computation on the image's headers or the run's state did
    /// not fit.
    Arithmetic,
}

/// Why a certificate made no run ([`CertificateOutcome::NotRun`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotRunCause {
    /// An input the role's runs need is absent from the image: the load
    /// config states no `SecurityCookie`, or cannot be read. A complete
    /// answer about a missing input, not a partial one.
    MissingInput,
    /// A limit of the sandbox: the answer is partial.
    Limit(RunLimit),
    /// The role is not run: a language handler (its kind comes through the
    /// handler shape), or an alignment no aligned probe role has.
    NotRunnable,
}

impl fmt::Display for RunEnding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunEnding::Returned => f.write_str("returned"),
            RunEnding::FastFail { code } => write!(f, "int 29h with code {code}"),
            RunEnding::Interrupt { vector, code } => {
                write!(f, "interrupt {vector:#x} with rcx {code:#x}")
            }
            RunEnding::Import {
                name,
                first_argument,
            } => write!(f, "a call through {name} ({first_argument:#x})"),
            RunEnding::Stopped(why) | RunEnding::Limit { why, .. } => write!(f, "stopped: {why}"),
        }
    }
}

/// One run's inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RunInputs {
    /// Which run of the role's certificate (`"size 0x7000"`, `"cookie
    /// matches"`, ...).
    pub label: String,
    /// The registers stated, by number in encoding order. Every general
    /// register but the stack pointer is stated: the role's inputs, and a
    /// distinct marker in each other one.
    pub registers: Vec<(u8, u64)>,
    /// The stack pointer before the call (the return address below it).
    pub sp: u64,
    /// The thread block's `StackLimit`.
    pub stack_limit: u64,
    /// The cookie laid over the image's `SecurityCookie` global, and where
    /// its value came from (`"image"` or `"default"`).
    pub cookie: Option<(u64, u64, &'static str)>,
}

/// What one run did to its caller's state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ObservedAbi {
    /// The registers whose value at the end differs from the input (the
    /// stack pointer is [`sp_delta`](Self::sp_delta)).
    pub clobbered: GprSet,
    /// Whether a status flag changed.
    pub flags_changed: bool,
    /// Whether the direction flag was set at the end.
    pub direction_set: bool,
    /// The stack pointer at the return less the one before the call; `None`
    /// when the run did not return.
    pub sp_delta: Option<i64>,
    /// The stack pages below the entry's page the run touched, as pages
    /// below the page of the stack pointer before the call, in the order
    /// first touched (consecutive repeats folded).
    pub pages_below: Vec<u64>,
    /// Whether the run wrote at or above the stack pointer before the
    /// call: the caller's frame.
    pub caller_frame_written: bool,
    /// `rcx` (`ecx`) at the end.
    pub rcx_after: u64,
}

/// One certificate run: its inputs, its ending, what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateRun {
    /// The inputs.
    pub inputs: RunInputs,
    /// How it ended.
    pub ending: RunEnding,
    /// What it did.
    pub observed: ObservedAbi,
    /// Instructions executed.
    pub steps: u64,
    /// Every encoding it executed in the image, by `iced_x86::Code` name,
    /// with `+f2`, `+f3` or `+seg` for a prefix that changes what it
    /// decodes to or does (task R22 §3.5: each is held to remu64's
    /// differential census by `rdex/tests/crt_helpers_encodings.recorded`).
    pub encodings: Vec<String>,
    /// The encodings of [`encodings`](Self::encodings) the differential
    /// oracle does not check against the host in this mode (its census
    /// names them as gaps or exempts them, or never saw them): what the
    /// run observed there is remu64's word alone.
    pub uncovered: Vec<String>,
}

/// An anchored body that was not confirmed.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CrtHelperCandidate {
    /// The body; for an [`AnchorShape::ImportCall`] candidate (a role's
    /// name imported from a library that is no CRT or loader library), the
    /// import's IAT slot.
    pub rva: u32,
    /// The role its anchor proposed.
    pub proposed: CrtHelperKind,
    /// The anchor's shape.
    pub shape: AnchorShape,
    /// How many anchor sites.
    pub anchor_sites: u32,
    /// Why it was not confirmed.
    pub refusal: Refusal,
}

/// What [`certify_at`] answers.
///
/// The role's **identity** (does the body behave as the role at all: probe
/// the pages and move the stack pointer; return on a matching cookie and
/// reach a listed ending on a mismatched one) is told apart from its
/// **effect** (do the runs lie inside the role's contract). A body that
/// behaves as the role and leaves the contract is
/// [`Certified`](Self::Certified) with an [`Effect::Refuted`]; a body that
/// does not behave as the role is [`Refused`](Self::Refused).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum CertificateOutcome {
    /// The body behaved as the role on every run.
    #[non_exhaustive]
    Certified {
        /// The role certified.
        kind: CrtHelperKind,
        /// The effect: observed inside the contract, or refuted.
        effect: Effect,
    },
    /// A run contradicted the role.
    #[non_exhaustive]
    Refused {
        /// Which run, and what it showed instead.
        refusal: CertificateRefusal,
    },
    /// No run was made.
    #[non_exhaustive]
    NotRun {
        /// Why, in a sentence.
        reason: String,
        /// Why, typed: a missing input, a sandbox limit, or a role that is
        /// not run.
        cause: NotRunCause,
    },
    /// Every run left the body by a tail `jmp` through one import before it
    /// could observe the role: the kind is inferred, not certified, and
    /// the effect is the role's contract by name ([`Effect::ByName`], exit
    /// [`HelperExit::TransfersToImport`]).
    #[non_exhaustive]
    Inferred {
        /// The role.
        kind: CrtHelperKind,
        /// The role's contract, unverified.
        effect: Effect,
        /// The import every run reached (`library!function`).
        reached: String,
        /// The runs.
        runs: Vec<CertificateRun>,
    },
}

impl CertificateOutcome {
    /// The coded finding this outcome is, about `subject` (the body):
    /// [`Refused`](Self::Refused) is `PE0332` (`crt-helper-candidate-refused`,
    /// a note), and [`Certified`](Self::Certified) with an
    /// [`Effect::Refuted`] is `PE0333` (`crt-helper-name-disagrees`,
    /// degraded): the kind [`certify_at`] was asked for is the one a name
    /// gives, and a run broke its contract. `None` otherwise.
    ///
    /// A refusal whose last run ended at a [`RunLimit`] is no verdict on
    /// the body: it is `PE0335` (`crt-helper-certificate-budget`,
    /// degraded).
    #[must_use]
    pub fn finding(&self, subject: &str) -> Option<Refusal> {
        match self {
            CertificateOutcome::Refused { refusal } if self.limit().is_some() => {
                Some(Refusal::degraded(
                    subject,
                    format!(
                        "a run of the certificate stopped at a limit of the sandbox, not at anything the body did: {refusal}; not certified"
                    ),
                    CRT_HELPER_CERTIFICATE_BUDGET,
                ))
            }
            CertificateOutcome::Refused { refusal } => Some(Refusal::note(
                subject,
                format!("the certificate refused the body: {refusal}"),
                CRT_HELPER_CANDIDATE_REFUSED,
            )),
            CertificateOutcome::Certified {
                kind,
                effect: Effect::Refuted { why, .. },
            } => Some(Refusal::degraded(
                subject,
                format!("named {kind}, and a run left its contract: {why}; no effect is reported"),
                CRT_HELPER_NAME_DISAGREES,
            )),
            _ => None,
        }
    }

    /// The sandbox limit that kept this certificate from a verdict: a
    /// [`NotRun`](Self::NotRun) for a limit, or a
    /// [`Refused`](Self::Refused) whose refusing (last) run ended at one.
    /// `None` for a verdict, and for a missing input.
    #[must_use]
    pub fn limit(&self) -> Option<RunLimit> {
        match self {
            CertificateOutcome::NotRun {
                cause: NotRunCause::Limit(limit),
                ..
            } => Some(*limit),
            CertificateOutcome::Refused { refusal } => match refusal.runs.last() {
                Some(CertificateRun {
                    ending: RunEnding::Limit { limit, .. },
                    ..
                }) => Some(*limit),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Why a body was not certified as a role: the run, and what it showed.
/// [`CertificateOutcome::finding`] codes it `PE0332`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateRefusal {
    /// The run's label.
    pub run: String,
    /// What it showed instead of the role's behaviour.
    pub why: String,
    /// Every run made, the refusing one last.
    pub runs: Vec<CertificateRun>,
}

impl fmt::Display for CertificateRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "run `{}`: {}", self.run, self.why)
    }
}

/// The CRT helpers of `parsed`, over the functions of `map` (slices S2
/// and S3).
///
/// The anchors of the image's code propose bodies for roles; its names
/// (exports and imports, unless
/// [`ignore_image_names`](CrtHelperOptions::ignore_image_names)) and the
/// caller's symbols name bodies; `.pdata`'s language handlers name the GS
/// handlers. Every body proposed or named is certified (a handler is not
/// run), and the answer is assembled by the precedence of
/// `crt_helpers/answer.rs`: a name decides the kind before an anchor, an
/// anchor before a handler shape, and a refuted effect is kept whatever a
/// name says.
pub fn crt_helpers(
    parsed: &ParsedImage<'_>,
    map: &FunctionMap,
    options: &CrtHelperOptions,
) -> Result<CrtHelpers, Cancelled> {
    if options.cancelled() {
        return Err(Cancelled);
    }
    let image = parsed.image();
    let wide = image.is_64_bit();
    let checkpoint = Checkpoint::new(options.cancel.as_ref());
    let cookie_va = certificate::cookie(parsed).ok().map(|(va, ..)| va);
    let mut scan = anchors::scan(
        parsed,
        map,
        cookie_va,
        options.symbols.is_some() && options.symbol_list.is_none(),
        &checkpoint,
    )?;
    let imports: &[PeImport] = parsed
        .imports_with_notes()
        .map(|(imports, _)| imports)
        .unwrap_or(&[]);
    let handlers = handlers::handler_records(image, imports, &scan.handlers);
    let mut exports: HashMap<u32, Vec<String>> = HashMap::new();
    if !options.ignore_image_names
        && let Ok(table) = parsed.exports()
    {
        for export in table {
            if let PeExportTarget::Address { rva } = export.target {
                exports
                    .entry(rva)
                    .or_default()
                    .extend(export.name.iter().chain(export.aliases.iter()).cloned());
            }
        }
    }
    let named_imports = if options.ignore_image_names {
        Vec::new()
    } else {
        imports
            .iter()
            .filter_map(|import| match &import.name {
                ImportName::Named(name) => {
                    names::role_of_name(name, wide).map(|kind| answer::NamedImport {
                        slot_rva: import.iat_rva,
                        library: import.library.clone(),
                        name: name.clone(),
                        kind,
                    })
                }
                ImportName::Ordinal(_) => None,
            })
            .collect()
    };
    let mut starts: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    starts.extend(map.candidates().iter().map(|c| c.start));
    let mut x87_takers = std::collections::BTreeSet::new();
    let mut record_linkers = std::collections::BTreeSet::new();
    if !wide {
        // The function map may hold few of a dumped or packed module's
        // functions, so every direct call's target is looked at too.
        let mut stride = checkpoint.stride(crate::cancel::PER_WALK);
        for &rva in &starts {
            if stride.tick() {
                return Err(Cancelled);
            }
            if x87::takes_st0(image, rva) {
                x87_takers.insert(rva);
            }
            if frames::links_a_record(image, rva) {
                record_linkers.insert(rva);
            }
        }
        // Each is looked at once, however many calls there are.
        let mut seen: std::collections::BTreeSet<u32> = starts.iter().copied().collect();
        let code = CodeRanges::executable(image);
        // Only the bytes the image holds: a section may declare gigabytes of zeros.
        let held = code.0.iter().flat_map(|&(from, to)| {
            let runs = image.image().held_ranges(from as usize..to as usize);
            runs.map(|(from, to)| (from as u32, to as u32))
        });
        'scan: for (from, to) in held {
            for at in (from..to).step_by(x87::SCAN_STEP) {
                if stride.tick() {
                    return Err(Cancelled);
                }
                for target in x87::branch_targets(image, at, to) {
                    if scan.decoded >= crate::limits::MAX_CODE_SCAN_BYTES_PER_IMAGE {
                        scan.capped = true;
                        break 'scan;
                    }
                    scan.decoded += x87::LOOK_BYTES;
                    if code.contains(target) && seen.insert(target) {
                        if x87::takes_st0(image, target) {
                            x87_takers.insert(target);
                        }
                        if frames::links_a_record(image, target) {
                            record_linkers.insert(target);
                        }
                    }
                }
            }
        }
    }
    starts.extend(exports.keys().copied());
    // The caller's symbols are asked at every listed symbol whose name is a
    // role's, when the caller lists them; otherwise at every entry of the
    // code, which the linear pass then decodes whole: a label the map holds
    // no start for (task R22 S2, ruling 2). Never only where the anchor
    // prefilter decoded (the controller's ruling on S4b).
    if options.symbols.is_some()
        && let Some(listed) = &options.symbol_list
    {
        // Only where a body can be (review I-2): a name that is not an
        // import slot's, at an address inside an executable section whose
        // byte the image holds (not merely on its page), that no import
        // slot or the IAT directory holds.
        let base = image.base();
        // The executable sections are indexed once, as sorted disjoint
        // ranges, so each listed name costs one binary search rather than a
        // walk over every section a hostile image declares (review R1-M2).
        let code = CodeRanges::executable(image);
        let iat = image.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_IAT);
        let slots: std::collections::HashSet<u32> =
            imports.iter().map(|import| import.iat_rva).collect();
        let is_slot = |rva: u32| {
            slots.contains(&rva)
                || iat.is_some_and(|(at, size)| {
                    rva >= at && u64::from(rva) < u64::from(at) + u64::from(size)
                })
        };
        // The list's length is the caller's; it is walked once, the cancel
        // probe asked as it goes (review M-4).
        let mut stride = checkpoint.stride(crate::cancel::PER_WALK);
        for (va, name) in listed.iter() {
            if stride.tick() {
                return Err(Cancelled);
            }
            let role = names::role_of_name(name, wide).is_some()
                || (!wide && x87::role_of_name(name).is_some());
            if names::is_import_slot_name(name) || !role {
                continue;
            }
            let Some(rva) = va.checked_sub(base).and_then(|rva| u32::try_from(rva).ok()) else {
                continue;
            };
            let held = image
                .image()
                .runs(rva as usize..rva as usize + 1)
                .next()
                .is_some();
            if held && code.contains(rva) && !is_slot(rva) {
                starts.push(rva);
            }
        }
    }
    starts.append(&mut scan.entries);
    let x87_imports = if options.ignore_image_names || wide {
        Vec::new()
    } else {
        imports
            .iter()
            .filter_map(|import| match &import.name {
                ImportName::Named(name) if names::crt_library(&import.library) => {
                    Some((import, name, x87::role_of_name(name)?))
                }
                _ => None,
            })
            .map(|(import, name, role)| X87Helper {
                body: HelperBody::Imported {
                    slot_rva: import.iat_rva,
                    library: import.library.clone(),
                    name: name.clone(),
                },
                role,
                identity: answer::name_identity(CrtHelperNameSource::ImportDirectory, name),
                effect: X87Effect::ByName {
                    why: "its body is in another module".to_string(),
                },
            })
            .collect()
    };
    let inputs = answer::Inputs {
        starts,
        imports: named_imports,
        x87_takers,
        record_linkers,
        x87_imports,
        sites: scan.sites,
        handlers,
        scan_capped: scan.capped.then_some(scan.decoded),
    };
    let mut env = ImageEnv {
        parsed,
        options,
        imports,
        exports,
    };
    answer::assemble(&mut env, inputs, answer::Limits::IMAGE)
}

/// Half-open RVA ranges, sorted and merged where they overlap or touch, so
/// that a containment test is one binary search (review R1-M2). Built once
/// per image: sorting is `O(s log s)` in the sections declared, and each
/// listed symbol then costs `O(log s)`.
struct CodeRanges(Vec<(u32, u32)>);

impl CodeRanges {
    fn executable(image: &PeImage) -> Self {
        Self::of(
            image
                .sections()
                .iter()
                .filter(|s| {
                    s.characteristics
                        & (object::pe::IMAGE_SCN_MEM_EXECUTE.0 | object::pe::IMAGE_SCN_CNT_CODE.0)
                        != 0
                })
                .map(|s| (s.rva, s.end_rva())),
        )
    }

    fn of(ranges: impl Iterator<Item = (u32, u32)>) -> Self {
        let mut sorted: Vec<(u32, u32)> = ranges.filter(|&(from, to)| from < to).collect();
        sorted.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (from, to) in sorted {
            match merged.last_mut() {
                Some(last) if from <= last.1 => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        Self(merged)
    }

    fn contains(&self, rva: u32) -> bool {
        // The last range starting at or below `rva`; merged ranges are
        // disjoint, so no earlier one can hold it.
        let after = self.0.partition_point(|&(from, _)| from <= rva);
        after
            .checked_sub(1)
            .is_some_and(|index| rva < self.0[index].1)
    }
}

/// [`answer::Env`] over one image.
struct ImageEnv<'p, 'a, 'o> {
    parsed: &'p ParsedImage<'a>,
    options: &'o CrtHelperOptions,
    imports: &'p [PeImport],
    /// The export names by address; empty when the image's names are
    /// ignored.
    exports: HashMap<u32, Vec<String>>,
}

impl answer::Env for ImageEnv<'_, '_, '_> {
    fn wide(&self) -> bool {
        self.parsed.image().is_64_bit()
    }

    fn names_at(&self, rva: u32) -> Vec<(CrtHelperNameSource, String)> {
        let mut names: Vec<(CrtHelperNameSource, String)> = self
            .exports
            .get(&rva)
            .into_iter()
            .flatten()
            .map(|name| (CrtHelperNameSource::ExportTable, name.clone()))
            .collect();
        if let Some(symbols) = &self.options.symbols
            && let Some(name) = symbols(self.parsed.image().base().saturating_add(u64::from(rva)))
        {
            names.push((CrtHelperNameSource::Symbols, name));
        }
        names
    }

    fn is_import_stub(&self, rva: u32) -> bool {
        bodies::import_stub(self.parsed.image(), rva, self.imports).is_some()
    }

    fn follow(&self, rva: u32) -> (u32, Vec<u32>) {
        bodies::follow_jumps(self.parsed.image(), rva)
    }

    fn certify(
        &mut self,
        rva: u32,
        kind: &CrtHelperKind,
        sizes: &[u64],
    ) -> Result<CertificateOutcome, Cancelled> {
        if self.options.cancelled() {
            return Err(Cancelled);
        }
        certificate::certify(
            self.parsed,
            rva,
            kind.clone(),
            sizes,
            self.options.cancel.as_ref(),
        )
    }

    fn certify_x87(&mut self, rva: u32, role: X87Role) -> Result<(X87Effect, u64), Cancelled> {
        x87::certify(self.parsed, rva, role, self.options.cancel.as_ref())
    }

    fn observe_frame(&mut self, rva: u32) -> Result<(Option<FrameEffect>, u64), Cancelled> {
        frames::observe(self.parsed, rva, self.options.cancel.as_ref())
    }
}

/// Certify the body at `rva` as `kind`, without an anchor: the oracle's
/// door, and the measurement slice S0b runs (the runs are
/// `certificate.rs`'s module doc). A language handler is not run
/// ([`CertificateOutcome::NotRun`]): its kind comes through the handler
/// shape (slice S3). No name is read: the import directory is used only to
/// tell a listed ending (`IsProcessorFeaturePresent`,
/// `RaiseFailFastException`) when a run calls through it.
pub fn certify_at(
    parsed: &ParsedImage<'_>,
    rva: u32,
    kind: CrtHelperKind,
    options: &CrtHelperOptions,
) -> Result<CertificateOutcome, Cancelled> {
    if options.cancelled() {
        return Err(Cancelled);
    }
    certificate::certify(parsed, rva, kind, &[], options.cancel.as_ref())
}
