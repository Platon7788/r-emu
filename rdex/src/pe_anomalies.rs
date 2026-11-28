//! What is odd about a PE file, in one call — wave 6 task 5 (VectRE item
//! 18): the section-table and header findings a packer, a protector or a
//! memory dump leaves behind, each with the numbers that triggered it.
//!
//! [`read_pe_anomalies`] walks the **file's** headers and section table
//! (never `SizeOfImage`, never a mapping) and returns one [`Anomaly`] per
//! finding. `PeInspect::anomalies` is the same walk from the probe. Nothing
//! here is a verdict: a section named `.vmp0` is *evidence* of VMProtect,
//! reported with the family string the published list attributes the name
//! to, and the consumer's "dump/packer mode" is its decision, not this
//! module's.
//!
//! # The rules, and where each number comes from
//!
//! | variant | rule | measured on |
//! |---|---|---|
//! | [`Anomaly::VirtualMuchLargerThanRaw`] | an **executable** section (`IMAGE_SCN_MEM_EXECUTE`) whose `VirtualSize` is more than [`VIRTUAL_TO_RAW_RATIO`] times its `SizeOfRawData`, or has no raw data at all (`ratio` is then `None`): address space the loader will execute that the file does not fill | the largest ratio over every executable section of the 10 System32 samples and the 216 PE files of the corpus that carry no other finding is **1.000** (a linker rounds raw data *up*); the smallest on a protected one is **2.087** (`aegisty.bin`), then 2.24 (`bb.dll`), 3.68/3.92/5.57 (`Core.dll`, `NWindow.dll`, `Engine.dll`), and `clmods.dll`'s `.text` and `.aaz0` have no raw data at all. Non-executable sections are not judged: MSVC folds `.bss` into `.data`, so a data section with a virtual size far above its raw size is every ordinary image. One known honest case: MSVC's `/INCREMENTAL` debug link writes `.textbss` — `CNT_UNINITIALIZED_DATA \| EXECUTE \| READ \| WRITE`, no raw data — so every debug build reports this and `WritableAndExecutable` on it; both are `Note`s, evidence of an incremental link and not of a packer (fix round 1, L6) |
//! | [`Anomaly::WritableAndExecutable`] | `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` on one section | none of the System32 samples; every section of `aegisty.bin` and `bb.dll`'s `.winlice` in the corpus |
//! | [`Anomaly::PackerSectionName`] | the name starts with a prefix of [`PACKER_SECTION_NAMES`], byte for byte | `bb.dll`'s `.winlice`; see the table's sources |
//! | [`Anomaly::HighEntropy`] | Shannon entropy of the bytes the loader copies for the section — the first `min(SizeOfRawData, VirtualSize rounded up to SectionAlignment)` bytes at `PointerToRawData`, clipped to the file, the same clip `PeImage::load` makes, so file bytes past the mapped extent are not counted (fix round 1, L7) — above [`ENTROPY_THRESHOLD`], 7.2 bits per byte as the consumer's request states it | none of the System32 samples (the highest is below 7.2); `.ncg0` of `Engine.dll` 7.974, `.aaz2` of `clmods.dll` 7.913, and also honest compressed data — `NPSWF32.dll`'s `.rdata` at 7.311 — which is why it is evidence |
//! | [`Anomaly::EntryPointOutsideCode`] | `AddressOfEntryPoint` is non-zero and no executable section's **mapped** extent (`VirtualSize`, or `SizeOfRawData` when that is zero, rounded up to `SectionAlignment` — the page-rounded rule of `PeImage::is_code_rva`, so this and task 2's `PE0018` agree) contains it; `section` names the first non-executable section that does, or is `None` for the headers or a gap | none in either sample |
//! | [`Anomaly::EntryPointZero`] | `AddressOfEntryPoint` is zero **and** the image is not a DLL (`IMAGE_FILE_DLL` clear): a DLL with no entry point is a resource-only or data-only DLL, which the loader accepts and which is ordinary (`ntdll.dll`'s is zero; so are `icudt.dll`'s and `msxml4r.dll`'s in the corpus), where an EXE with none has nowhere to start | none |
//! | [`Anomaly::SectionsOverlap`] | the loader's own rule (`PE0004`): sections sorted by RVA, each one's extent its `VirtualSize` (or `SizeOfRawData` when that is zero) rounded up to `SectionAlignment`; a section that starts below the previous end, or below `SizeOfHeaders`, overlaps. Every section that overlaps an earlier one is reported once, paired with the earlier section that reaches farthest — so the list is complete in the sections it names, in one pass over the sorted table | none |
//! | [`Anomaly::HeadersTooSmallForSectionTable`] | `SizeOfHeaders` is below `e_lfanew + 4 + 20 + SizeOfOptionalHeader + NumberOfSections * 40`: the loader's headers mapping does not reach the end of the section table | none |
//! | [`Anomaly::RichHeaderErasedOrForged`] | a Rich header whose key does not verify ([`RichHeader::checksum_ok`] false), or none at all where a block would be — `e_lfanew` past `0x80` with the bytes from `0x80` to `e_lfanew` all zero, a hole the size of a Rich block. A stub cut at `0x80` (`clmods.dll`, `L2.exe`) or a linker that never writes one (lld, `e_lfanew` `0x78`) leaves no hole and is not reported: absence alone is not evidence | none of the System32 samples (every key verifies) |
//! | [`Anomaly::ManagedImage`] | the image declares a CLR header (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`); `il_only` is its `ILONLY` flag, or `None` when the header cannot be read | none (the oracle's managed image is `mscorlib.dll`, off-sample) |
//! | [`Anomaly::ImportsDestroyed`] | **not raised by this task**: the shape is reserved for wave 6 task 7, which rebuilds imports from a dump and knows how many IAT slots still resolve against how many descriptors survive | — |
//!
//! Every variant carries a code from [`crate::diagnostics::REGISTRY`]
//! (`PE0020`..`PE0028`, plus `PE0004` and `PE0006` for the two findings the
//! loader already has a code for), is a `Note` when folded into
//! [`Diagnostics`], and prints as the sentence a person reads.
//!
//! # Order
//!
//! The list is deterministic: image-level findings first (entry point,
//! headers, Rich, CLR), then per section in section-table order, and within
//! one section in the order of the table above. With the `parallel` feature
//! the per-section pass fans out over rayon and the result is sorted after
//! the join, so both builds produce the same list (`tests/pe_anomalies_test.rs`
//! pins it both ways).
//!
//! # Cost
//!
//! Everything but the entropy is header arithmetic. The entropy is one pass
//! over every section's raw bytes — the file's size, not `SizeOfImage` — with
//! a 256-bin histogram; `benches/readers.rs` measures it on a 300 MiB fixture
//! and `readers.recorded` carries the number.
//!
//! [`RichHeader::checksum_ok`]: crate::pe_rich::RichHeader::checksum_ok
//! [`Diagnostics`]: crate::diagnostics::Diagnostics

use core::fmt;
use std::borrow::Cow;

use anyhow::Result;
use object::pe;

use crate::cancel::{Checkpoint, ReadOptions};
use crate::diagnostics::{self, Refusal, Severity};
use crate::pe_file::{FileView, SectionRange};
use crate::pe_provenance::PeProvenanceError;

/// Shannon entropy above which a section is reported as [`Anomaly::HighEntropy`]:
/// 7.2 bits per byte, the number the consumer's request names. Random or
/// well-compressed bytes sit near 8.0; native code sits between 5.5 and
/// 6.5; the highest section of the ten System32 samples is below this.
pub const ENTROPY_THRESHOLD: f64 = 7.2;

/// `VirtualSize / SizeOfRawData` above which an executable section is
/// reported as [`Anomaly::VirtualMuchLargerThanRaw`]: 2.0.
///
/// Measured 2026-09-19 (the module doc's table): every executable section
/// of the ten System32 samples and of the 210 corpus files with no other
/// finding is at or below 1.000, and the smallest ratio on a protected
/// image is 2.087. Two sits in that gap with room on both sides; it is a
/// measured choice, not a derivation.
pub const VIRTUAL_TO_RAW_RATIO: f64 = 2.0;

/// The file offset the Microsoft linker writes the Rich header at: right
/// after the 0x40-byte DOS header and the 0x40-byte stub program.
const RICH_SLOT_OFFSET: usize = 0x80;

/// Section-name prefixes a published packer-signature list attributes to
/// a packer or protector, as `(prefix, family)`. A match is `starts_with`
/// on the name's bytes — `.vmp` matches `.vmp0`, `.vmp1`, `.vmp2`; `UPX`
/// matches `UPX0`..`UPX2` — and is reported as
/// [`Anomaly::PackerSectionName`] with the family as **evidence**, never as
/// a verdict.
///
/// # Sources
///
/// Every entry cites where its attribution comes from, and an entry with no
/// source is not in the table (the controller's ruling for this task).
///
/// * **Hexacorn, "PE Section Names – re-visited"**, 2016-12-15,
///   <https://www.hexacorn.com/blog/2016/12/15/pe-section-names-re-visited/>,
///   read 2026-09-19. Each line below quotes that article's row:
///   `.vmp0`/`.vmp1`/`.vmp2` – VMProtect packer; `Themida`/`.Themida` –
///   Themida Packer; `WinLicen` – WinLicense (Themida) Protector;
///   `UPX0`/`UPX1`/`UPX2` and `.UPX0`/`.UPX1`/`.UPX2` – UPX packer;
///   `.petite` – Petite Packer; `.enigma1`/`.enigma2` – Enigma Protector;
///   `.MPRESS1`/`.MPRESS2` – Mpress Packer; `.nsp0`/`.nsp1` – NsPack
///   packer; `.neolit`/`.neolite` – Neolite Packer; `.perplex` – Perplex
///   PE-Protector; `.aspack` – Aspack packer; `.adata` – Aspack
///   packer/Armadillo packer; `.yP`/`.y0da` – Y0da Protector; `.taz` –
///   some version of PESpin; `.mackt` – ImpRec-created section.
/// * **Detect It Easy's signature database**
///   (<https://github.com/horsicq/Detect-It-Easy>, `db/PE`, commit
///   `e8b15e06764f` of 2026-09-19, cloned and read the same day; fix round
///   1, L1): `protector_Oreans_CodeVirtualizer.2.sg` line 9,
///   `PE.isSectionNamePresent(".vlizer")` → "Oreans CodeVirtualizer";
///   `protector_Themida.2.sg` lines 64–67, `.themida` → "3.XX" and
///   `.winlice` → "3.XX, Winlicense" under `meta("protector",
///   "Themida/Winlicense")`; and the section-name table of
///   `__GenericHeuristicAnalysis_By_DosX.7.sg` (`dbCollectionOfSectionNamesDict`,
///   lines 3033–3034): `["Themida", "3.XX", [".loadcon", ".themida",
///   ".winlice"]]` and `["Themida", null, [".stub01", "WinLicen",
///   ".v-lizer", "Themida "]]`, line 3049 `["CodeVirtualizer", null,
///   ".vlizer"]`. So `.v-lizer` (the spelling `aegisty.bin` in the corpus
///   carries) is Themida's row and `.vlizer` (no hyphen) is Code
///   Virtualizer's; the two are different names in that database and are
///   two entries here. The database attributes `.perplex` to ACProtect
///   where the article says Perplex PE-Protector; the family string names
///   both.
/// * **Measured, this host, 2026-09-19**: `.winlice` and `.themida` are
///   also what the corpus and the consumer's request spell; `bb.dll`
///   carries `.winlice` with `.boot` as its entry-point section — **`.boot`
///   is not in the table**: no row of either source names it (the
///   database's Themida script matches the entry-point bytes and the
///   three names above, never `.boot`), and other things use the name.
///   Neither corpus file carries the vendor's name as a string; the
///   attribution is the name itself, which is why it is evidence.
///
/// # What is deliberately **not** here
///
/// The consumer's request lists `.aaz*`, and the corpus has `clmods.dll`
/// with `.aaz0`..`.aaz2` and `L2.exe` with `.aaz0`/`.aaz2`; the same corpus
/// has `Engine.dll`, `Core.dll` and `NWindow.dll` with `.ncg0`..`.ncg6`.
/// No published list read for this task attributes either prefix to a
/// family, and neither file names its protector anywhere in its bytes
/// (searched for `Themida`, `Oreans`, `WinLicense`, `VMProtect`,
/// `nProtect`, `GameGuard`), so a family string for them would be a guess
/// wearing a table's clothes. Both are still reported — as
/// [`Anomaly::VirtualMuchLargerThanRaw`] and [`Anomaly::HighEntropy`], the
/// findings that do not need a name — and `docs/VECTRE-REQUESTS-STATUS.md`
/// carries the open question.
pub const PACKER_SECTION_NAMES: &[(&str, &str)] = &[
    (".vmp", "VMProtect"),
    (".themida", "Themida"),
    (".Themida", "Themida"),
    ("Themida", "Themida"),
    ("WinLicen", "WinLicense"),
    (".winlice", "WinLicense"),
    (".loadcon", "Themida"),
    (".stub01", "Themida"),
    (".v-lizer", "Themida"),
    (".vlizer", "Oreans Code Virtualizer"),
    ("UPX", "UPX"),
    (".UPX", "UPX"),
    (".petite", "Petite"),
    (".enigma", "Enigma Protector"),
    (".MPRESS", "MPRESS"),
    (".nsp", "NsPack"),
    (".neolit", "Neolite"),
    (".perplex", "Perplex PE-Protector/ACProtect"),
    (".aspack", "ASPack"),
    (".adata", "ASPack/Armadillo"),
    (".yP", "Y0da Protector"),
    (".y0da", "Y0da Protector"),
    (".taz", "PESpin"),
    (".mackt", "ImpRec"),
];

/// The family [`PACKER_SECTION_NAMES`] attributes a section name to, or
/// `None`. The first matching prefix wins; the table has no prefix that is
/// a prefix of another with a different family.
pub fn packer_family(section_name: &str) -> Option<&'static str> {
    PACKER_SECTION_NAMES
        .iter()
        .find(|(prefix, _)| section_name.starts_with(prefix))
        .map(|(_, family)| *family)
}

/// One finding of [`read_pe_anomalies`]. `#[non_exhaustive]`: match with
/// a wildcard arm; a later task may add a variant or a field.
///
/// Every variant is evidence with its numbers; [`code`](Self::code) is the
/// registry code, [`section`](Self::section) the section it is about, and
/// `Display` the sentence.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Anomaly {
    /// `PE0020`: an executable section whose virtual extent the file does
    /// not fill — the target of an unpacker.
    VirtualMuchLargerThanRaw {
        /// The section's name.
        section: String,
        /// `VirtualSize`.
        virtual_size: u32,
        /// `SizeOfRawData`.
        raw_size: u32,
        /// `virtual_size / raw_size`, or `None` when `raw_size` is 0 — the
        /// section has no raw data at all, and a ratio that is not a number
        /// would not survive a JSON round trip (fix round 1, M1).
        ratio: Option<f64>,
        /// [`VIRTUAL_TO_RAW_RATIO`].
        threshold: f64,
    },
    /// `PE0021`: a section the loader maps writable and executable.
    WritableAndExecutable {
        /// The section's name.
        section: String,
    },
    /// `PE0022`: a section name a published list attributes to a packer.
    PackerSectionName {
        /// The section's name.
        section: String,
        /// The family [`PACKER_SECTION_NAMES`] attributes it to — evidence.
        /// `Cow` so the table's `&'static str` costs nothing and the type
        /// is still `DeserializeOwned` (a `&'static str` field would make
        /// the derive borrow — fix round 1, M1).
        family: Cow<'static, str>,
    },
    /// `PE0023`: a section whose raw bytes look random or compressed.
    HighEntropy {
        /// The section's name.
        section: String,
        /// Shannon entropy in bits per byte, over `bytes` bytes.
        entropy: f64,
        /// [`ENTROPY_THRESHOLD`].
        threshold: f64,
        /// How many raw bytes the entropy was taken over.
        bytes: u32,
    },
    /// `PE0024`: the entry point is in no executable section.
    EntryPointOutsideCode {
        /// `AddressOfEntryPoint`.
        entry_rva: u32,
        /// The non-executable section it lies in, or `None` for the headers
        /// or a gap between sections.
        section: Option<String>,
    },
    /// `PE0025`: an EXE with `AddressOfEntryPoint` zero.
    EntryPointZero,
    /// `PE0004`: two sections share address space (or a section starts
    /// inside the headers, in which case `first` is `the headers`).
    SectionsOverlap {
        /// The earlier section (by RVA), or `the headers`.
        first: String,
        /// `first`'s `(rva, end)` as the loader would map it.
        first_range: (u32, u32),
        /// The section that starts inside `first`.
        second: String,
        /// `second`'s `(rva, end)`.
        second_range: (u32, u32),
    },
    /// `PE0026`: `SizeOfHeaders` ends before the section table does.
    HeadersTooSmallForSectionTable {
        /// `SizeOfHeaders`.
        size_of_headers: u32,
        /// `e_lfanew + 4 + 20 + SizeOfOptionalHeader + NumberOfSections * 40`.
        needed: u32,
    },
    /// `PE0027`: the Rich header's key does not verify, or the slot a
    /// linker writes it in is a hole of zeros.
    RichHeaderErasedOrForged {
        /// A Rich block is present and its key is not the checksum:
        /// forged, or rewritten by a tool that did not re-key it.
        checksum_mismatch: bool,
        /// No Rich block, and this many zero bytes from `0x80` to
        /// `e_lfanew` where one would be: erased.
        zeroed_bytes: u32,
    },
    /// `PE0006`: the image is a .NET assembly; `PeImage::load` refuses it
    /// and the code is in IL, not in `.text`.
    ManagedImage {
        /// `COMIMAGE_FLAGS_ILONLY`, or `None` when the directory is
        /// declared but its header cannot be read (`PeInspect::clr_header`
        /// says why).
        il_only: Option<bool>,
    },
    /// `PE0028`: the import descriptors are gone and the IAT still resolves
    /// — a dump. **Reserved for wave 6 task 7**; this task never raises it.
    ImportsDestroyed {
        /// IAT slots that still resolve to an export of a loaded module.
        iat_slots: u32,
        /// Import descriptors that survive.
        descriptors: u32,
    },
}

impl Anomaly {
    /// The registry code (`PE0020`-style; `PE0004` and `PE0006` for the two
    /// findings the loader already names).
    pub fn code(&self) -> &'static str {
        match self {
            Anomaly::VirtualMuchLargerThanRaw { .. } => diagnostics::VIRTUAL_SIZE_FAR_ABOVE_RAW,
            Anomaly::WritableAndExecutable { .. } => diagnostics::WRITABLE_AND_EXECUTABLE,
            Anomaly::PackerSectionName { .. } => diagnostics::PACKER_SECTION_NAME,
            Anomaly::HighEntropy { .. } => diagnostics::HIGH_ENTROPY,
            Anomaly::EntryPointOutsideCode { .. } => diagnostics::ENTRY_POINT_OUTSIDE_CODE,
            Anomaly::EntryPointZero => diagnostics::ENTRY_POINT_ZERO,
            Anomaly::SectionsOverlap { .. } => diagnostics::SECTIONS_OVERLAP,
            Anomaly::HeadersTooSmallForSectionTable { .. } => {
                diagnostics::HEADERS_TOO_SMALL_FOR_SECTION_TABLE
            }
            Anomaly::RichHeaderErasedOrForged { .. } => diagnostics::RICH_HEADER_ERASED_OR_FORGED,
            Anomaly::ManagedImage { .. } => diagnostics::MANAGED_IMAGE,
            Anomaly::ImportsDestroyed { .. } => diagnostics::IMPORTS_DESTROYED,
        }
    }

    /// The section the finding is about (`second` for an overlap), or
    /// `None` for an image-level finding.
    pub fn section(&self) -> Option<&str> {
        match self {
            Anomaly::VirtualMuchLargerThanRaw { section, .. }
            | Anomaly::WritableAndExecutable { section }
            | Anomaly::PackerSectionName { section, .. }
            | Anomaly::HighEntropy { section, .. } => Some(section),
            Anomaly::SectionsOverlap { second, .. } => Some(second),
            Anomaly::EntryPointOutsideCode { section, .. } => section.as_deref(),
            Anomaly::EntryPointZero
            | Anomaly::HeadersTooSmallForSectionTable { .. }
            | Anomaly::RichHeaderErasedOrForged { .. }
            | Anomaly::ManagedImage { .. }
            | Anomaly::ImportsDestroyed { .. } => None,
        }
    }

    /// The severity every anomaly folds into [`Diagnostics`] at: `Note` —
    /// the result is complete and this is something worth naming.
    ///
    /// [`Diagnostics`]: crate::diagnostics::Diagnostics
    pub fn severity(&self) -> Severity {
        Severity::Note
    }

    /// The subject a [`Refusal`] made from this carries: `section <name>`
    /// or `image`.
    fn subject(&self) -> String {
        match self.section() {
            Some(section) => format!("section {section}"),
            None => "image".to_string(),
        }
    }

    /// The rank the module doc's order sorts by within one section, and
    /// for image-level findings among themselves.
    fn rank(&self) -> u8 {
        match self {
            Anomaly::EntryPointZero => 0,
            Anomaly::EntryPointOutsideCode { .. } => 1,
            Anomaly::HeadersTooSmallForSectionTable { .. } => 2,
            Anomaly::RichHeaderErasedOrForged { .. } => 3,
            Anomaly::ManagedImage { .. } => 4,
            Anomaly::ImportsDestroyed { .. } => 5,
            Anomaly::VirtualMuchLargerThanRaw { .. } => 10,
            Anomaly::WritableAndExecutable { .. } => 11,
            Anomaly::PackerSectionName { .. } => 12,
            Anomaly::HighEntropy { .. } => 13,
            Anomaly::SectionsOverlap { .. } => 14,
        }
    }
}

impl fmt::Display for Anomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Anomaly::VirtualMuchLargerThanRaw {
                section,
                virtual_size,
                raw_size,
                ratio,
                threshold,
            } => match ratio {
                None => write!(
                    f,
                    "executable section {section} declares VirtualSize {virtual_size:#x} and no raw data at all: the loader maps {virtual_size:#x} executable bytes the file does not fill (threshold {threshold})"
                ),
                Some(ratio) => write!(
                    f,
                    "executable section {section} declares VirtualSize {virtual_size:#x} over SizeOfRawData {raw_size:#x}, {ratio:.2} times what the file holds (threshold {threshold})"
                ),
            },
            Anomaly::WritableAndExecutable { section } => write!(
                f,
                "section {section} is both writable and executable (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)"
            ),
            Anomaly::PackerSectionName { section, family } => write!(
                f,
                "section {section} carries a name the packer-signature list attributes to {family}"
            ),
            Anomaly::HighEntropy {
                section,
                entropy,
                threshold,
                bytes,
            } => write!(
                f,
                "section {section} has Shannon entropy {entropy:.3} bits per byte over {bytes:#x} raw bytes, above {threshold}: random or compressed"
            ),
            Anomaly::EntryPointOutsideCode { entry_rva, section } => match section {
                Some(section) => write!(
                    f,
                    "the entry point {entry_rva:#x} lies in section {section}, which is not executable"
                ),
                None => write!(
                    f,
                    "the entry point {entry_rva:#x} lies in no section, or in the headers"
                ),
            },
            Anomaly::EntryPointZero => {
                write!(
                    f,
                    "AddressOfEntryPoint is zero on an image that is not a DLL"
                )
            }
            Anomaly::SectionsOverlap {
                first,
                first_range,
                second,
                second_range,
            } => write!(
                f,
                "section {second} at [{:#x}, {:#x}) starts inside {first} at [{:#x}, {:#x})",
                second_range.0, second_range.1, first_range.0, first_range.1
            ),
            Anomaly::HeadersTooSmallForSectionTable {
                size_of_headers,
                needed,
            } => write!(
                f,
                "SizeOfHeaders {size_of_headers:#x} ends before the section table does ({needed:#x} bytes are needed)"
            ),
            Anomaly::RichHeaderErasedOrForged {
                checksum_mismatch,
                zeroed_bytes,
            } => {
                if *checksum_mismatch {
                    write!(
                        f,
                        "the Rich header's key does not equal its checksum: rewritten or forged"
                    )
                } else {
                    write!(
                        f,
                        "no Rich header, and {zeroed_bytes:#x} zero bytes from 0x80 to e_lfanew where a linker would have written one: erased"
                    )
                }
            }
            Anomaly::ManagedImage { il_only } => match il_only {
                Some(true) => write!(f, "a .NET assembly, IL only: the code is not in .text"),
                Some(false) => write!(
                    f,
                    "a .NET assembly with native code (ILONLY clear): the entry point is a runtime stub"
                ),
                None => write!(
                    f,
                    "a .NET assembly whose CLR header cannot be read (the directory is declared)"
                ),
            },
            Anomaly::ImportsDestroyed {
                iat_slots,
                descriptors,
            } => write!(
                f,
                "the import directory is destroyed: {iat_slots} IAT slots still resolve against {descriptors} surviving descriptors"
            ),
        }
    }
}

impl From<Anomaly> for Refusal {
    /// An anomaly as a `Note` with its code, subject and sentence — the
    /// same fold `LoadNote` has, so a consumer can carry the list in a
    /// [`Diagnostics`](crate::diagnostics::Diagnostics).
    fn from(anomaly: Anomaly) -> Self {
        Refusal::note(anomaly.subject(), anomaly.to_string(), anomaly.code())
    }
}

/// Shannon entropy of `bytes` in bits per byte: `-Σ p(b) log2 p(b)` over
/// the 256 byte values, 0.0 for an empty slice, at most 8.0.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    entropy_of(&counts, bytes.len())
}

/// How many bytes the entropy count reads between two asks of a
/// cancellable scan's checkpoint: 4 MiB, about 1.5 ms of counting (task R8:
/// `msedge.dll`'s 250 MB code section is 100 ms in one piece).
const ENTROPY_CHUNK: usize = 4 << 20;

/// [`shannon_entropy`] asking `checkpoint` between [`ENTROPY_CHUNK`]s:
/// `None` once it says the call is cancelled. The same number: the counts
/// are the same, only gathered in pieces.
fn shannon_entropy_under(bytes: &[u8], checkpoint: &Checkpoint<'_>) -> Option<f64> {
    let mut counts = [0u64; 256];
    for chunk in bytes.chunks(ENTROPY_CHUNK) {
        if checkpoint.poll() {
            return None;
        }
        for &byte in chunk {
            counts[usize::from(byte)] += 1;
        }
    }
    Some(entropy_of(&counts, bytes.len()))
}

/// The entropy of a byte histogram over `len` bytes.
fn entropy_of(counts: &[u64; 256], len: usize) -> f64 {
    if len == 0 {
        return 0.0;
    }
    let total = len as f64;
    counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let p = count as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// Every [`Anomaly`] of `file`, in the module doc's order.
///
/// `file` is the file's bytes. The only refusal is a file that is not a
/// PE32/PE32+ this crate can parse the headers of; a well-formed header
/// with any content is a result, however odd — oddness is what the result
/// reports.
pub fn read_pe_anomalies(file: &[u8]) -> Result<Vec<Anomaly>> {
    read_pe_anomalies_typed(file).map_err(anyhow::Error::from)
}

/// [`read_pe_anomalies`] with the typed refusal.
pub fn read_pe_anomalies_typed(
    file: &[u8],
) -> std::result::Result<Vec<Anomaly>, PeProvenanceError> {
    let view = FileView::parse(file)?;
    Ok(scan(&view, &Checkpoint::never()))
}

/// [`read_pe_anomalies`] under `options` (task R8): the same findings, or
/// an error whose root is [`Cancelled`](crate::cancel::Cancelled) once the
/// options' probe answers `true` — the entropy pass reads every section's
/// raw bytes, 100 ms on `msedge.dll` — never a list read in part.
pub fn read_pe_anomalies_with(file: &[u8], options: &ReadOptions) -> Result<Vec<Anomaly>> {
    let checkpoint = options.checkpoint();
    let view = FileView::parse(file)?;
    let found = scan(&view, &checkpoint);
    checkpoint.settle(Ok(found))
}

/// The scan proper, over a parsed view: image-level findings, the
/// per-section pass (fanned out under `parallel`), the overlap sweep, then
/// one sort into the documented order. Once `checkpoint` says the call is
/// cancelled, the findings are not the file's and the caller settles.
pub(crate) fn scan(view: &FileView<'_>, checkpoint: &Checkpoint<'_>) -> Vec<Anomaly> {
    let mut out: Vec<(Option<usize>, Anomaly)> = Vec::new();
    image_level(view, &mut out);

    let per_section = per_section_pass(view, checkpoint);
    out.extend(
        per_section
            .into_iter()
            .flat_map(|(index, list)| list.into_iter().map(move |a| (Some(index), a))),
    );
    overlaps(view, &mut out);

    // Image-level first (`None < Some`), then by section-table index, then
    // by the variant's rank. A stable sort keeps two findings of one rank
    // — two overlaps naming the same later section cannot happen, but the
    // rule costs nothing — in generation order.
    out.sort_by_key(|(index, anomaly)| (*index, anomaly.rank()));
    out.into_iter().map(|(_, anomaly)| anomaly).collect()
}

/// The findings about the image as a whole.
fn image_level(view: &FileView<'_>, out: &mut Vec<(Option<usize>, Anomaly)>) {
    let entry = view.entry_point_rva;
    let is_dll = view.file_characteristics & pe::IMAGE_FILE_DLL.0 != 0;
    if entry == 0 {
        if !is_dll {
            out.push((None, Anomaly::EntryPointZero));
        }
    } else {
        // One rule for "executable RVA" across the crate: the page-rounded
        // extent `PeImage::is_code_rva`'s bitmap uses (fix round 1, M2), so
        // this and task 2's `PE0018` cannot disagree on an entry point in
        // the zero fill past `VirtualSize`. Any executable section that
        // maps the RVA answers; a non-executable one is named only when no
        // executable one does (packers overlap sections, and table order
        // must not let a data section shadow the code section).
        let containers = || {
            view.sections
                .iter()
                .filter(|section| contains_mapped(section, view.section_alignment, entry))
        };
        let executable = containers().any(is_executable);
        if !executable {
            out.push((
                None,
                Anomaly::EntryPointOutsideCode {
                    entry_rva: entry,
                    section: containers().next().map(SectionRange::name_text),
                },
            ));
        }
    }

    // `PE\0\0` (4) + IMAGE_FILE_HEADER (20) + the optional header + the
    // table. Every term is a header field; the sum is at most
    // 2^32 + 2^16 + 65535 * 40, which is why it is taken in u64.
    let needed = u64::from(view.nt_headers_offset)
        + 24
        + u64::from(view.size_of_optional_header)
        + view.sections.len() as u64 * 40;
    if u64::from(view.size_of_headers) < needed {
        out.push((
            None,
            Anomaly::HeadersTooSmallForSectionTable {
                size_of_headers: view.size_of_headers,
                needed: u32::try_from(needed).unwrap_or(u32::MAX),
            },
        ));
    }

    match crate::pe_rich::read_rich_header(view.file) {
        Some(rich) if !rich.checksum_ok => out.push((
            None,
            Anomaly::RichHeaderErasedOrForged {
                checksum_mismatch: true,
                zeroed_bytes: 0,
            },
        )),
        Some(_) => {}
        None => {
            let e_lfanew = view.nt_headers_offset as usize;
            if e_lfanew > RICH_SLOT_OFFSET
                && let Some(slot) = view.file.get(RICH_SLOT_OFFSET..e_lfanew)
                && slot.iter().all(|&b| b == 0)
            {
                out.push((
                    None,
                    Anomaly::RichHeaderErasedOrForged {
                        checksum_mismatch: false,
                        zeroed_bytes: u32::try_from(slot.len()).unwrap_or(u32::MAX),
                    },
                ));
            }
        }
    }

    if view
        .directory(crate::pe_clr::DIRECTORY_COM_DESCRIPTOR)
        .is_some()
    {
        let il_only = crate::pe_clr::read_clr_header_typed(view.file)
            .ok()
            .flatten()
            .map(|header| header.is_il_only());
        out.push((None, Anomaly::ManagedImage { il_only }));
    }
}

/// Whether `section`'s **mapped** extent — [`declared_extent`] rounded up
/// to `SectionAlignment`, what the loader maps and what
/// `PeImage::is_code_rva` marks — contains `rva`. Saturating: a section
/// declared to the top of the address space contains everything after it.
fn contains_mapped(section: &SectionRange, alignment: u32, rva: u32) -> bool {
    rva.checked_sub(section.rva)
        .is_some_and(|delta| delta < mapped_extent(section, alignment))
}

/// [`declared_extent`] rounded up to `alignment` (at least 1), saturating
/// to `u32::MAX` when the rounding overflows.
fn mapped_extent(section: &SectionRange, alignment: u32) -> u32 {
    declared_extent(section)
        .checked_next_multiple_of(alignment.max(1))
        .unwrap_or(u32::MAX)
}

/// `VirtualSize`, or `SizeOfRawData` when that is zero — the extent the
/// loader gives the section before rounding.
fn declared_extent(section: &SectionRange) -> u32 {
    if section.virtual_size == 0 {
        section.raw_size
    } else {
        section.virtual_size
    }
}

fn is_executable(section: &SectionRange) -> bool {
    section.characteristics & pe::IMAGE_SCN_MEM_EXECUTE.0 != 0
}

fn is_writable(section: &SectionRange) -> bool {
    section.characteristics & pe::IMAGE_SCN_MEM_WRITE.0 != 0
}

/// The raw bytes the loader would copy for `section`: the first
/// `min(SizeOfRawData, mapped extent)` bytes at `PointerToRawData`, clipped
/// to the file — the same clip `PeImage::load` makes, so bytes the file
/// holds past what is mapped are not counted (fix round 1, L7). Empty when
/// the section has no raw data or its pointer is past the file.
fn raw_bytes<'a>(view: &FileView<'a>, section: &SectionRange) -> &'a [u8] {
    if section.raw_size == 0 {
        return &[];
    }
    let copied = section
        .raw_size
        .min(mapped_extent(section, view.section_alignment));
    let start = section.raw_offset as usize;
    let end = section
        .raw_offset
        .checked_add(copied)
        .map_or(view.file.len(), |end| (end as usize).min(view.file.len()));
    view.file.get(start..end).unwrap_or(&[])
}

/// The findings about one section, in the module doc's order.
fn one_section(
    view: &FileView<'_>,
    section: &SectionRange,
    checkpoint: &Checkpoint<'_>,
) -> Vec<Anomaly> {
    let name = section.name_text();
    let mut out = Vec::new();
    if is_executable(section) {
        let ratio = (section.raw_size != 0)
            .then(|| f64::from(section.virtual_size) / f64::from(section.raw_size));
        let unfilled = section.raw_size == 0 && section.virtual_size != 0;
        if unfilled || ratio.is_some_and(|ratio| ratio > VIRTUAL_TO_RAW_RATIO) {
            out.push(Anomaly::VirtualMuchLargerThanRaw {
                section: name.clone(),
                virtual_size: section.virtual_size,
                raw_size: section.raw_size,
                ratio,
                threshold: VIRTUAL_TO_RAW_RATIO,
            });
        }
    }
    if is_executable(section) && is_writable(section) {
        out.push(Anomaly::WritableAndExecutable {
            section: name.clone(),
        });
    }
    if let Some(family) = packer_family(&name) {
        out.push(Anomaly::PackerSectionName {
            section: name.clone(),
            family: Cow::Borrowed(family),
        });
    }
    let raw = raw_bytes(view, section);
    if !raw.is_empty() {
        let Some(entropy) = shannon_entropy_under(raw, checkpoint) else {
            return out;
        };
        if entropy > ENTROPY_THRESHOLD {
            out.push(Anomaly::HighEntropy {
                section: name,
                entropy,
                threshold: ENTROPY_THRESHOLD,
                bytes: u32::try_from(raw.len()).unwrap_or(u32::MAX),
            });
        }
    }
    out
}

/// [`one_section`] over every section, as `(table index, findings)` —
/// rayon under `parallel`, a plain iterator otherwise; the caller sorts.
#[cfg(feature = "parallel")]
fn per_section_pass(
    view: &FileView<'_>,
    checkpoint: &Checkpoint<'_>,
) -> Vec<(usize, Vec<Anomaly>)> {
    use rayon::prelude::*;
    view.sections
        .par_iter()
        .enumerate()
        .map(|(index, section)| (index, one_section(view, section, checkpoint)))
        .collect()
}

/// [`one_section`] over every section, single-threaded.
#[cfg(not(feature = "parallel"))]
fn per_section_pass(
    view: &FileView<'_>,
    checkpoint: &Checkpoint<'_>,
) -> Vec<(usize, Vec<Anomaly>)> {
    view.sections
        .iter()
        .enumerate()
        .map(|(index, section)| (index, one_section(view, section, checkpoint)))
        .collect()
}

/// The overlap sweep: sections sorted by RVA, each compared with the
/// headers and with the earlier section that reaches farthest.
fn overlaps(view: &FileView<'_>, out: &mut Vec<(Option<usize>, Anomaly)>) {
    let alignment = view.section_alignment.max(1);
    // `(rva, end, index)`: the end is the declared extent rounded up to the
    // alignment, saturating rather than wrapping — a section declared to
    // the top of the address space overlaps everything after it.
    let mut ordered: Vec<(u32, u32, usize)> = view
        .sections
        .iter()
        .enumerate()
        .map(|(index, section)| {
            let end = section
                .rva
                .saturating_add(mapped_extent(section, alignment));
            (section.rva, end, index)
        })
        .collect();
    ordered.sort_by_key(|&(rva, end, index)| (rva, end, index));

    let name = |index: usize| view.sections[index].name_text();
    // The section reaching farthest so far, as `(end, index)`.
    let mut farthest: Option<(u32, usize)> = None;
    for &(rva, end, index) in &ordered {
        if rva < view.size_of_headers {
            out.push((
                Some(index),
                Anomaly::SectionsOverlap {
                    first: "the headers".to_string(),
                    first_range: (0, view.size_of_headers),
                    second: name(index),
                    second_range: (rva, end),
                },
            ));
        } else if let Some((far_end, far_index)) = farthest
            && rva < far_end
        {
            out.push((
                Some(index),
                Anomaly::SectionsOverlap {
                    first: name(far_index),
                    first_range: (view.sections[far_index].rva, far_end),
                    second: name(index),
                    second_range: (rva, end),
                },
            ));
        }
        if farthest.is_none_or(|(far_end, _)| end > far_end) {
            farthest = Some((end, index));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_the_three_shapes_a_reader_expects() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[7u8; 4096]), 0.0);
        let every: Vec<u8> = (0..=255u8).cycle().take(65536).collect();
        assert!((shannon_entropy(&every) - 8.0).abs() < 1e-9);
        let two: Vec<u8> = [0u8, 255].iter().copied().cycle().take(1000).collect();
        assert!((shannon_entropy(&two) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn the_packer_table_matches_by_prefix_and_names_a_family_for_each() {
        assert_eq!(packer_family(".vmp0"), Some("VMProtect"));
        assert_eq!(packer_family(".vmp2"), Some("VMProtect"));
        assert_eq!(packer_family("UPX1"), Some("UPX"));
        assert_eq!(packer_family(".UPX0"), Some("UPX"));
        assert_eq!(packer_family(".winlice"), Some("WinLicense"));
        assert_eq!(packer_family(".themida"), Some("Themida"));
        assert_eq!(packer_family(".MPRESS1"), Some("MPRESS"));
        assert_eq!(packer_family(".enigma2"), Some("Enigma Protector"));
        assert_eq!(packer_family(".v-lizer"), Some("Themida"));
        assert_eq!(packer_family(".vlizer"), Some("Oreans Code Virtualizer"));
        assert_eq!(packer_family(".loadcon"), Some("Themida"));
        assert_eq!(packer_family(".boot"), None, "unsourced, deliberately");
        assert_eq!(packer_family(".text"), None);
        assert_eq!(packer_family(".data"), None);
        assert_eq!(packer_family(".rdata"), None);
        assert_eq!(packer_family(".aaz0"), None, "unsourced, deliberately");
        assert_eq!(packer_family(".ncg0"), None, "unsourced, deliberately");
        for (prefix, family) in PACKER_SECTION_NAMES {
            assert!(!prefix.is_empty() && !family.is_empty());
            assert!(prefix.len() <= 8, "{prefix} does not fit a section name");
        }
        // No prefix of the table is a prefix of another with a different
        // family, so "first match wins" is not an order dependence.
        for (a, fa) in PACKER_SECTION_NAMES {
            for (b, fb) in PACKER_SECTION_NAMES {
                if a != b && b.starts_with(a) {
                    assert_eq!(fa, fb, "{a} is a prefix of {b} with another family");
                }
            }
        }
    }

    #[test]
    fn every_variant_has_a_registry_code_and_a_section_or_none() {
        let all = [
            Anomaly::VirtualMuchLargerThanRaw {
                section: "a".into(),
                virtual_size: 2,
                raw_size: 1,
                ratio: Some(2.0),
                threshold: VIRTUAL_TO_RAW_RATIO,
            },
            Anomaly::WritableAndExecutable {
                section: "a".into(),
            },
            Anomaly::PackerSectionName {
                section: "a".into(),
                family: Cow::Borrowed("x"),
            },
            Anomaly::HighEntropy {
                section: "a".into(),
                entropy: 7.5,
                threshold: ENTROPY_THRESHOLD,
                bytes: 1,
            },
            Anomaly::EntryPointOutsideCode {
                entry_rva: 1,
                section: Some("a".into()),
            },
            Anomaly::EntryPointZero,
            Anomaly::SectionsOverlap {
                first: "b".into(),
                first_range: (0, 1),
                second: "a".into(),
                second_range: (0, 1),
            },
            Anomaly::HeadersTooSmallForSectionTable {
                size_of_headers: 1,
                needed: 2,
            },
            Anomaly::RichHeaderErasedOrForged {
                checksum_mismatch: true,
                zeroed_bytes: 0,
            },
            Anomaly::ManagedImage {
                il_only: Some(true),
            },
            Anomaly::ImportsDestroyed {
                iat_slots: 1,
                descriptors: 0,
            },
        ];
        for anomaly in &all {
            let code = anomaly.code();
            assert!(
                diagnostics::REGISTRY.iter().any(|entry| entry.code == code),
                "{code} is not in the registry"
            );
            let entry = diagnostics::REGISTRY
                .iter()
                .find(|entry| entry.code == code)
                .expect("found above");
            assert!(
                entry.severities.contains(&Severity::Note),
                "{code} is not raised at Note"
            );
            let refusal = Refusal::from(anomaly.clone());
            assert_eq!(refusal.code, code);
            assert_eq!(refusal.severity, Severity::Note);
            assert_eq!(refusal.to_string(), format!("{code}: {anomaly}"));
            match anomaly.section() {
                Some(section) => assert_eq!(refusal.subject, format!("section {section}")),
                None => assert_eq!(refusal.subject, "image"),
            }
        }
        let mut codes: Vec<&str> = all.iter().map(Anomaly::code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len(), "one code per variant");
    }

    #[test]
    fn a_non_pe_is_refused_by_name() {
        let error = read_pe_anomalies_typed(b"not a pe").unwrap_err();
        assert!(matches!(error, PeProvenanceError::NotPe { .. }));
        let error = read_pe_anomalies(b"not a pe").unwrap_err();
        assert!(error.downcast_ref::<PeProvenanceError>().is_some());
    }

    #[test]
    #[cfg(windows)]
    fn kernel32_has_no_anomaly() {
        let file = std::fs::read(r"C:\Windows\System32\kernel32.dll").expect("readable");
        let anomalies = read_pe_anomalies(&file).expect("kernel32.dll parses");
        assert!(anomalies.is_empty(), "{anomalies:?}");
    }
}
