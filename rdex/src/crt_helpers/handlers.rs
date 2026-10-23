//! The GS language handlers, through one seam (task R22 S3, design §2.5
//! and the `HandlerRecord` row of §4.1).
//!
//! A `__GSHandlerCheck*` body is never run: its kind comes from the code
//! shape today's resolver reads ([`resolve_handler_kind_with_evidence`]
//! over `pe_exception`'s built-in table), and only through
//! [`handler_shape`], the one place R22 asks — the seam task K7a re-points
//! at its pattern packs ([`ShapeEvidence`] then carries the pack). R22 adds
//! no shape row and no call confirmation of its own.
//!
//! Which handlers to ask about is the image's `.pdata`: every primary
//! `UNWIND_INFO` with a language handler names one (the census is read by
//! `anchors.rs`'s pass over the prologues), and [`handler_records`] turns
//! that census into one record per body, the `jmp rel32` stubs folded in.
//! The effect is the role's contract by name ([`super::Effect::ByName`],
//! exit [`super::HelperExit::HandlerDisposition`]).

use super::ShapeEvidence;
use super::bodies::{follow_jumps, import_stub};
use crate::pe_exception::{HandlerKind, resolve_handler_kind_with_evidence};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport};

/// The kind the **code shape** at `base + handler_rva` gives, and the
/// evidence: `None` when no shape matches, or when a name rather than a
/// shape decided it. `environment` names what the body calls, never the
/// body itself: a `__GSHandlerCheck_EH*` body's tail jump through an
/// import is how `_EH` is told from `_EH4`.
pub(super) fn handler_shape(
    memory: &dyn remu64::memory::MemoryTrait,
    base: u64,
    handler_rva: u32,
    environment: &dyn Fn(u64) -> Option<String>,
) -> Option<(HandlerKind, ShapeEvidence)> {
    match resolve_handler_kind_with_evidence(memory, base, handler_rva, environment)? {
        (kind, Some(toolset)) => Some((kind, ShapeEvidence::BuiltInTable { toolset })),
        (_, None) => None,
    }
}

/// The `library!function` a `jmp [IAT]` stub at `va` goes through: the
/// environment [`handler_shape`] is given. An import names what a body
/// calls, so reading it is allowed on the blind pass; a name the image
/// gives a helper itself is not.
pub(super) fn environment_names<'i>(
    image: &'i PeImage,
    imports: &'i [PeImport],
) -> impl Fn(u64) -> Option<String> + 'i {
    move |va: u64| {
        let rva = u32::try_from(va.checked_sub(image.base())?).ok()?;
        let import = import_stub(image, rva, imports)?;
        match &import.name {
            ImportName::Named(name) => Some(format!("{}!{name}", import.library)),
            ImportName::Ordinal(_) => None,
        }
    }
}

/// One GS language handler `.pdata` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HandlerRecord {
    /// The body.
    pub(super) body: u32,
    /// The `jmp rel32` stubs the records named instead (an incremental
    /// link's ILT).
    pub(super) thunks: Vec<u32>,
    /// One of the four `__GSHandlerCheck*`.
    pub(super) kind: HandlerKind,
    /// The shape that decided it.
    pub(super) evidence: ShapeEvidence,
    /// How many `UNWIND_INFO`s name it (through a stub or not).
    pub(super) records: u32,
}

/// Whether `kind` is a GS handler role (the other handlers are not R22's).
pub(super) fn is_gs_handler(kind: &HandlerKind) -> bool {
    matches!(
        kind,
        HandlerKind::GsHandlerCheck
            | HandlerKind::GsHandlerCheckSeh
            | HandlerKind::GsHandlerCheckEh
            | HandlerKind::GsHandlerCheckEh4
    )
}

/// The GS handler records of `census` (handler RVA, how many records name
/// it), one per body, ascending: each asked through [`handler_shape`], the
/// other handlers dropped.
pub(super) fn handler_records(
    image: &PeImage,
    imports: &[PeImport],
    census: &[(u32, u32)],
) -> Vec<HandlerRecord> {
    let memory = image.as_memory();
    let environment = environment_names(image, imports);
    let mut out: Vec<HandlerRecord> = Vec::new();
    for &(rva, records) in census {
        let Some((kind, evidence)) = handler_shape(&memory, image.base(), rva, &environment) else {
            continue;
        };
        if !is_gs_handler(&kind) {
            continue;
        }
        let (body, thunks) = follow_jumps(image, rva);
        match out.iter_mut().find(|r| r.body == body) {
            Some(record) => {
                record.records = record.records.saturating_add(records);
                for thunk in thunks {
                    if !record.thunks.contains(&thunk) {
                        record.thunks.push(thunk);
                    }
                }
            }
            None => out.push(HandlerRecord {
                body,
                thunks,
                kind,
                evidence,
                records,
            }),
        }
    }
    out.sort_unstable_by_key(|r| r.body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function_map::test_image::{self, CODE, RDATA};

    /// The measured `__GSHandlerCheck` shape of `pe_exception`'s table
    /// (29 bytes; the `rel32` is this test's own).
    const GS_HANDLER_CHECK: [u8; 29] = [
        0x48, 0x83, 0xEC, 0x28, 0x4D, 0x8B, 0x41, 0x38, 0x48, 0x8B, 0xCA, 0x49, 0x8B, 0xD1, 0xE8,
        0, 0, 0, 0, 0xB8, 0x01, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];

    /// The measured 14.51 `__C_specific_handler` shape (a handler, not a
    /// GS role).
    const C_SPECIFIC_HANDLER: [u8; 41] = [
        0x4C, 0x89, 0x4C, 0x24, 0x20, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56,
        0x41, 0x57, 0x48, 0x83, 0xEC, 0x48, 0x4C, 0x8B, 0xF1, 0x49, 0x8B, 0xE9, 0x49, 0x8B, 0xC8,
        0x49, 0x8B, 0xD8, 0x4C, 0x8B, 0xEA, 0xE8, 0, 0, 0, 0,
    ];

    fn jmp(from: u32, to: u32) -> [u8; 5] {
        let r = ((i64::from(to) - i64::from(from) - 5) as i32).to_le_bytes();
        [0xE9, r[0], r[1], r[2], r[3]]
    }

    /// `__GSHandlerCheck` at 0x1000, an ILT stub to it at 0x1100,
    /// `__C_specific_handler` at 0x1200, a body no shape knows at 0x1300.
    fn image() -> PeImage {
        let mut text = vec![0xCCu8; 0x400];
        text[..29].copy_from_slice(&GS_HANDLER_CHECK);
        text[0x100..0x105].copy_from_slice(&jmp(0x1100, 0x1000));
        text[0x200..0x200 + 41].copy_from_slice(&C_SPECIFIC_HANDLER);
        text[0x300] = 0xC3;
        test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, text),
                (".rdata", 0x2000, RDATA, vec![0u8; 0x100]),
            ],
            &[],
            0x1000,
        )
    }

    #[test]
    fn the_seam_answers_a_shape_with_its_evidence_and_nothing_a_name_decided() {
        let image = image();
        let memory = image.as_memory();
        let base = image.base();
        let none = |_: u64| None;
        assert_eq!(
            handler_shape(&memory, base, 0x1000, &none),
            Some((
                HandlerKind::GsHandlerCheck,
                ShapeEvidence::BuiltInTable {
                    toolset: "14.44/14.51/14.52"
                }
            ))
        );
        // Through its stub, the same shape.
        assert_eq!(
            handler_shape(&memory, base, 0x1100, &none).map(|(k, _)| k),
            Some(HandlerKind::GsHandlerCheck)
        );
        assert_eq!(handler_shape(&memory, base, 0x1300, &none), None);
        // A name decides before any shape: that is not the seam's answer.
        let named = |_: u64| Some("__GSHandlerCheck".to_string());
        assert_eq!(handler_shape(&memory, base, 0x1000, &named), None);
    }

    #[test]
    fn the_records_are_one_per_gs_body_with_the_stubs_folded_and_other_handlers_dropped() {
        let image = image();
        let records = handler_records(
            &image,
            &[],
            &[(0x1000, 3), (0x1100, 2), (0x1200, 7), (0x1300, 1)],
        );
        assert_eq!(
            records,
            vec![HandlerRecord {
                body: 0x1000,
                thunks: vec![0x1100],
                kind: HandlerKind::GsHandlerCheck,
                evidence: ShapeEvidence::BuiltInTable {
                    toolset: "14.44/14.51/14.52"
                },
                records: 5,
            }]
        );
        assert!(is_gs_handler(&HandlerKind::GsHandlerCheckEh4));
        assert!(!is_gs_handler(&HandlerKind::CSpecificHandler));
    }
}
