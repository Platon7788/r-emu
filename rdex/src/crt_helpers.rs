//! Statically linked CRT helpers, by role and by behaviour — task R22.
//!
//! **Slice S0a: the shape only.** This module states the answer the oracle
//! (`tests/crt_helpers_oracle.rs`) holds rdex to, and answers nothing yet:
//! [`crt_helpers`] returns no helper and says it did not search
//! ([`PartialReason::NotImplemented`]), and [`certify_at`] runs nothing
//! ([`CertificateOutcome::NotRun`]). The oracle lands red against it, by
//! name, before any anchor or certificate exists (the design's red-first
//! rule). The anchors, the behavioural certificate in the sandbox, the
//! effects and the diagnostics come in the later slices.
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

use std::fmt;
use std::sync::Arc;

use crate::cancel::{CancelProbe, Cancelled};
use crate::diagnostics::{Diagnostics, Refusal};
use crate::evidence::Tier;
use crate::function_map::FunctionMap;
use crate::parsed_image::ParsedImage;
use crate::pe_exception::HandlerKind;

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
}

impl fmt::Debug for CrtHelperOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrtHelperOptions")
            .field("cancel", &self.cancel.is_some())
            .field("symbols", &self.symbols.is_some())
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

    /// The caller's symbols: a virtual address to its name (a PDB is one
    /// source). A name decides a kind only as a name; the effect is still
    /// observed.
    #[must_use]
    pub fn with_symbols(
        mut self,
        symbols: Arc<dyn Fn(u64) -> Option<String> + Send + Sync>,
    ) -> Self {
        self.symbols = Some(symbols);
        self
    }

    /// `true`: the image's export and import names are not read, so every
    /// kind comes from an anchor and a certificate (the oracle's blind pass).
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
    /// Why the answer is not the whole image's; empty when it is.
    pub partial: Vec<PartialReason>,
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
pub enum PartialReason {
    /// Nothing was searched: the analysis is not written yet (task R22,
    /// slice S0a).
    NotImplemented,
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
#[derive(Debug, Clone)]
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
        source: NameSource,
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
}

/// Where a name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameSource {
    /// The image's export table.
    ExportTable,
    /// The image's import directory.
    ImportDirectory,
    /// The caller's symbols.
    Symbols,
}

/// The call-site shapes that propose a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    Observed {},
    /// No run: an imported body, or a handler. The role's contract,
    /// unverified.
    #[non_exhaustive]
    ByName {},
    /// A run left the role's contract. No effect is usable.
    #[non_exhaustive]
    Refuted {},
}

impl Effect {
    /// Whether a consumer may use this effect: [`Observed`](Self::Observed)
    /// and [`ByName`](Self::ByName), never [`Refuted`](Self::Refuted).
    #[must_use]
    pub fn is_usable(&self) -> bool {
        !matches!(self, Effect::Refuted { .. })
    }
}

/// An anchored body that was not confirmed.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CrtHelperCandidate {
    /// The body.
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
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum CertificateOutcome {
    /// The body behaved as the role on every run.
    #[non_exhaustive]
    Certified {
        /// The role certified.
        kind: CrtHelperKind,
        /// The effect observed.
        effect: Effect,
    },
    /// A run contradicted the role.
    #[non_exhaustive]
    Refused {
        /// Which run, and what it showed instead.
        refusal: Refusal,
    },
    /// No run was made.
    #[non_exhaustive]
    NotRun {
        /// Why.
        reason: String,
    },
}

/// The CRT helpers of `parsed`, over the functions of `map`.
///
/// **S0a stub:** answers no helper, with [`PartialReason::NotImplemented`].
pub fn crt_helpers(
    parsed: &ParsedImage<'_>,
    map: &FunctionMap,
    options: &CrtHelperOptions,
) -> Result<CrtHelpers, Cancelled> {
    let _ = (parsed, map);
    if options.cancelled() {
        return Err(Cancelled);
    }
    Ok(CrtHelpers {
        partial: vec![PartialReason::NotImplemented],
        ..CrtHelpers::default()
    })
}

/// Certify the body at `rva` as `kind`, without an anchor: the oracle's
/// door, and the measurement slice S0b runs.
///
/// **S0a stub:** runs nothing ([`CertificateOutcome::NotRun`]).
pub fn certify_at(
    parsed: &ParsedImage<'_>,
    rva: u32,
    kind: CrtHelperKind,
    options: &CrtHelperOptions,
) -> Result<CertificateOutcome, Cancelled> {
    let _ = (parsed, rva, kind);
    if options.cancelled() {
        return Err(Cancelled);
    }
    Ok(CertificateOutcome::NotRun {
        reason: "the certificate is not written yet (task R22, slice S0a)".to_string(),
    })
}
