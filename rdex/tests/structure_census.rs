//! A structure census for `rdex`: which PE data directories and which minidump
//! streams the crate reads, compares against the host, refuses by name, or
//! ignores.
//!
//! # Why this file exists
//!
//! `docs/CLAIMS.md` says *Complete* needs a finite inventory **and** named
//! exemptions. The ISA side has one — `remu64/tests/differential/census.rs`
//! partitions every claimed encoding into covered, exempt-with-argument and
//! gap, with floors that ratchet. `rdex` had nothing of the kind for the
//! structures it reads, and an export-forwarder bug plus three tests that could
//! not fail landed in exactly that gap in the week this file was written.
//!
//! This file is the inventory. It does **not** close anything: a directory or
//! stream it reports as `ignored` stays ignored, and the number of those is the
//! finding, printed and capped so that it cannot grow in silence.
//!
//! # The two populations
//!
//! - **PE data directories.** All sixteen `IMAGE_DIRECTORY_ENTRY_*` slots, in
//!   index order, each with the `rdex/src` function that reads it (or none),
//!   the `rdex/tests/*_oracle.rs` test function that compares that reading
//!   against the host (or none), and the `bail!` text where `rdex` refuses the
//!   directory by name. Presence is counted over [`PE_SAMPLE`]: the union of
//!   the module lists the seven PE host oracles already compare, read from
//!   `C:\Windows\System32` on this host.
//! - **Minidump streams.** Every official `MINIDUMP_STREAM_TYPE` from
//!   `ThreadListStream` (3) to `ThreadNamesStream` (24), same columns. Presence
//!   is counted over dumps this test writes of its own process with
//!   `MiniDumpWriteDump`, at the three dump types the crate's own oracles use or
//!   an analyst would — see `census::DUMP_FIXTURES`. No `.dmp` is checked in
//!   (`.gitignore` says `*.dmp`), so the fixtures are written, read and
//!   removed here.
//!
//! # The four statuses, and the rule for each
//!
//! | status | means | evidence the table must carry |
//! |---|---|---|
//! | `compared` | a `*_oracle.rs` compares what `rdex` read against the host | at least one reader **and** at least one oracle function, both live (grep-checked) |
//! | `read-not-compared` | a reader exists and no oracle compares it | at least one reader, no oracle |
//! | `refused-by-design` | `rdex` `bail!`s naming the structure | the bail text, and it must grep out of the named file |
//! | `ignored` | present in real input; no code path reads or refuses it | no reader, no oracle, no refusal |
//!
//! `refused-by-design` is deliberately narrow. `check_directories` *skips* the
//! security directory by index because it is a file offset rather than an RVA —
//! that is not a refusal, and until hardening wave 4 nothing read the
//! certificate table either, so the row said `ignored`; `pe_certificates.rs`
//! now reads it from the file bytes and the row says `compared`. A row is a
//! refusal only where the message a caller would see names the thing.
//!
//! # Two ratchets per population, not one
//!
//! A floor on what is classified (read, compared or refused) and a **cap** on
//! what is ignored. Copying `census.rs`'s house style: every constant carries
//! the run that measured it, and the printout says `is N, measured M` when a
//! floor sits below or a cap sits above its measurement, because a ratchet with
//! slack tolerates losing exactly the distance in silence.
//!
//! # What the compared rows do and do not prove
//!
//! `compared` is a statement about the *reader named in the row*, over the
//! images or dumps the named oracle happens to use. `EXPORT` was `compared`
//! through the symbolizer's own parse of guest memory
//! (`pe_symbolizer.rs::parse_export_table`) while `pe_exports.rs::read_pe_exports`
//! — a second reader of the same directory — had only fixture tests; since
//! wave 6 task 11 the symbolizer has no reader of its own (it reads through
//! `pe_exports` and `pe_imports`, GW-1), and the row lists the readers that
//! remain and the note says which one each oracle stands behind. Likewise a
//! `*_oracle.rs` test that reads a directory only to *derive an exclusion* is
//! not a reader in `rdex`, and such a row says `ignored` with the note saying
//! what the oracle does with it. `LOAD_CONFIG` was that shape until hardening
//! wave 4 gave it `read_pe_load_config` (the process oracle had read it only to
//! exclude the security cookie from its comparison; now the reader reads it and
//! the same oracle compares the cookie); `IAT` was the other — the oracle read
//! it as an *independent reference* against `read_pe_imports` — until the same
//! wave made the reader itself hold every slot to the directory, at which point
//! the reader reads it and the same oracle compares it.
//!
//! # Host
//!
//! Both halves need Windows on x86-64: the PE half reads `System32`, the
//! minidump half calls `MiniDumpWriteDump`. `RDEX_REQUIRE_STRUCTURE_CENSUS=1`
//! turns the skip into a failure and `cargo xtask gate` sets it. The
//! classification tables and every consistency check on them run on every
//! host; only the presence counts and the caps need the host.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate and is deliberately exempt: calling
//! `MiniDumpWriteDump` on this process is the point of the minidump half. The
//! call itself is `dump_fixture/`, shared with `minidump_host_oracle.rs`.

mod host_files;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::PathBuf;

mod dump_fixture;
mod pe_fixture;

/// The census record's writer — `remu64/tests/census_record/mod.rs`, shared
/// by path with the differential census and `api_census.rs`, for the reason
/// its header gives. This file writes the record's `[structure-census]`
/// section under `RDEX_CENSUS_BLESS=1` and checks it on every other run.
#[path = "../../remu64/tests/census_record/mod.rs"]
mod census_record;

// ===========================================================================
// The gate
// ===========================================================================

/// The strict-mode variable. `cargo xtask gate` sets it; `xtask` has a test
/// that derives `ORACLE_STRICT_ENV` from the sources and fails if a name
/// referenced under `rdex/tests/` is not carried there.
const REQUIRE_STRUCTURE_CENSUS: &str = "RDEX_REQUIRE_STRUCTURE_CENSUS";

/// The shared gate in `dump_fixture`, under this file's own strict variable.
/// The skip is counted there and the strict-mode panic is exercised there, by
/// `dump_fixture::strict_mode_panics_on_skip` and its siblings in this binary.
fn host_can_run_the_census() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_STRUCTURE_CENSUS)
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_structure_census_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_census(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

/// libtest captures the print macros and swallows a passing test's output;
/// this file's whole purpose is to *report a table*, so the report has to
/// survive being emitted by a test that passes.
fn report(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

// ===========================================================================
// The classification
// ===========================================================================

/// What the census says about one directory or stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Compared,
    ReadNotCompared,
    RefusedByDesign,
    Ignored,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Compared => "compared",
            Status::ReadNotCompared => "read-not-compared",
            Status::RefusedByDesign => "refused-by-design",
            Status::Ignored => "ignored",
        }
    }

    /// Read, compared or refused: everything that is not `ignored`.
    fn is_classified(self) -> bool {
        self != Status::Ignored
    }
}

/// A function under `rdex/src` that reads the structure.
///
/// `function` is either a bare name — the needle is `fn name(` anywhere in the
/// file — or `Type::name`, and then the `fn name(` has to sit inside an `impl`
/// block whose header names `Type`. The second form is for names the file
/// shares between types: `MinidumpMemory::new` rather than `new`, because a
/// bare `fn new(` would go on matching the first helper struct to grow a
/// constructor after `MinidumpMemory`'s was renamed.
struct Reader {
    file: &'static str,
    function: &'static str,
}

/// A test function under `rdex/tests` that compares the reader's answer
/// against the host.
struct Oracle {
    file: &'static str,
    function: &'static str,
}

/// Where `rdex` refuses the structure by name. `bail_text` is the fragment of
/// the message that sits on one source line, pasted verbatim so a reworded
/// refusal turns the row false.
struct Refusal {
    file: &'static str,
    function: &'static str,
    bail_text: &'static str,
}

/// One row of either table.
struct Row {
    /// PE: the data-directory index. Minidump: the `MINIDUMP_STREAM_TYPE` value.
    id: u32,
    name: &'static str,
    readers: &'static [Reader],
    compared_by: &'static [Oracle],
    refusal: Option<Refusal>,
    status: Status,
    /// Why the row says what it says, where the columns alone do not.
    note: &'static str,
}

const fn reader(file: &'static str, function: &'static str) -> Reader {
    Reader { file, function }
}

const fn oracle(file: &'static str, function: &'static str) -> Oracle {
    Oracle { file, function }
}

const fn ignored(id: u32, name: &'static str, note: &'static str) -> Row {
    Row {
        id,
        name,
        readers: &[],
        compared_by: &[],
        refusal: None,
        status: Status::Ignored,
        note,
    }
}

/// The sixteen `IMAGE_DIRECTORY_ENTRY_*` slots, read out of the code and not
/// out of memory. Every reader, oracle and bail text named here is grep-checked
/// against the file it names by [`every_name_in_the_tables_is_live`].
const PE_TABLE: [Row; 16] = [
    Row {
        id: 0,
        name: "EXPORT",
        readers: &[
            reader("src/pe_exports.rs", "read_pe_exports"),
            reader("src/pe_exports.rs", "read_pe_exports_from_memory"),
        ],
        compared_by: &[
            oracle(
                "tests/pe_symbolizer_host_oracle.rs",
                "every_named_export_is_where_the_host_puts_it",
            ),
            oracle(
                "tests/pe_symbolizer_host_oracle.rs",
                "every_forwarder_target_is_where_the_host_resolves_it",
            ),
            oracle(
                "tests/pe_symbolizer_host_oracle.rs",
                "exports_from_memory_equal_the_file_reader_and_the_hosts_get_proc_address",
            ),
            oracle(
                "tests/loader_parity_oracle.rs",
                "x64_corpus_every_module_the_host_loads_is_read_as_get_proc_address_reads_it",
            ),
            oracle(
                "tests/loader_parity_oracle.rs",
                "x86_corpus_every_module_the_host_loads_is_read_as_get_proc_address_reads_it",
            ),
            oracle(
                "tests/loader_parity_oracle.rs",
                "both_export_readers_agree_entry_for_entry_over_the_corpus",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "the first two oracles stand behind the symbolizer's reading of guest memory against GetProcAddress — through PeImage::from_mapped_memory and read_pe_exports since wave 6 task 11 (2026-09-22; before, a private parse_export_table with no ceiling on NumberOfNames and a u32 add of Base that wrapped, GW-1 / PS-1); the third (hardening wave 5, task 7) holds read_pe_exports_from_memory to read_pe_exports entry for entry on the same four DLLs. Since task 8 (2026-09-18) both readers are one core over an RvaSource by the loader's rule, and the loader-parity oracle compares that core with GetProcAddress by ordinal and by name over every DLL the host loads from System32 and SysWOW64 (400 each, bounded) and RDEX_PE_CORPUS at both bitnesses — 76,000 ordinals and 70,000 names on 2026-09-18, Engine.dll's 13,780 among them — and the two backings with each other over the same corpus",
    },
    Row {
        id: 1,
        name: "IMPORT",
        readers: &[
            reader("src/pe_imports.rs", "read_pe_imports"),
            reader("src/pe_imports.rs", "read_pe_imports_from_memory"),
        ],
        compared_by: &[
            oracle(
                "tests/pe_process_host_oracle.rs",
                "binding_the_imports_changes_exactly_the_import_address_table",
            ),
            oracle(
                "tests/pe_imports_memory_host_oracle.rs",
                "every_system32_module_of_a_full_dump_reads_the_imports_its_file_declares",
            ),
            oracle(
                "tests/pe_imports_memory_host_oracle.rs",
                "a_host_bound_descriptor_without_a_lookup_table_is_noted_and_its_range_rebuilds",
            ),
            oracle(
                "tests/pe_imports_memory_host_oracle.rs",
                "the_core_reads_what_objects_import_reader_reads_on_every_system_image",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "presence counted by RVA (data_directory_rva): Windows ignores this directory's size; the oracle stands behind read_pe_imports, which since wave 6 task 11 (2026-09-22) is also the symbolizer's and type recovery's only import reader (the symbolizer's private parse_import_table, bounded by nothing, is gone — GW-1; type recovery's own walk, which counted no ordinal slot and cut the chain at 4,096 descriptors in silence, is gone — fix round 1, I4) and holds the chain to MAX_IMPORT_DESCRIPTORS and the directory's slots to MAX_IAT_SLOTS, each refused by name. Since task R2 (2026-09-23) it is one core with read_pe_imports_from_memory, which reads a dumped module's descriptors: the second oracle holds it to read_pe_imports on the file for every System32 module of a full dump of the test process (21 modules, 8,222 imports equal, the loader's bind notwithstanding), and the third a host-bound fixture with no lookup table, which memory notes rather than names and whose noted range rebuild_imports_from_memory resolves to GetProcAddress's answers. Fix round 1 (2026-09-24): the fourth holds the core to object 0.40's import reader, which it replaced, over every System32 and SysWOW64 image both read (6,066 images, 865,848 imports and 134,374 delay-load imports equal, every declared class 0)",
    },
    Row {
        id: 2,
        name: "RESOURCE",
        readers: &[
            reader("src/pe_resources.rs", "read_pe_resources"),
            reader("src/pe_resources.rs", "walk_resource_directory"),
            reader("src/pe_resources.rs", "resource_facts"),
            reader("src/pe_resources.rs", "resource_facts_from"),
        ],
        compared_by: &[
            oracle(
                "tests/pe_resources_host_oracle.rs",
                "every_version_block_we_read_is_the_one_the_host_hands_out_and_every_miss_agrees",
            ),
            oracle(
                "tests/pe_resources_host_oracle.rs",
                "the_shims_under_the_emulator_answer_what_the_host_answers_on_the_same_dlls",
            ),
            oracle(
                "tests/pe_resources_host_oracle.rs",
                "the_language_the_host_falls_back_to_is_the_one_we_fall_back_to_on_every_telling_set",
            ),
            oracle(
                "tests/pe_resource_facts_host_oracle.rs",
                "system32_pe32_plus_resource_facts_are_the_hosts",
            ),
            oracle(
                "tests/pe_resource_facts_host_oracle.rs",
                "syswow64_pe32_resource_facts_are_the_hosts",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "the tree is walked by walk_resource_directory through either byte source — read_pe_resources on the file, winapi/resources.rs's FindResource shims in guest memory — and both are compared with the host's own FindResourceW/LoadResource/SizeofResource/LockResource on the same DLLs: the HRSRC is the entry's address and the sixteen bytes there, the size and the data bytes agree, every miss carries the host's error code, and the language fallback is measured on fixtures under three thread UI languages. A type the host serves from a .mui companion (winhttp.dll's RT_STRING on this host) lands outside the module and is counted, not compared. On the shipped sample every entry found on both sides is RT_VERSION/1 (the four System32 DLLs, and three SysWOW64 ones through the 32-bit call path); string names, several languages and the failure codes are compared on fixtures the oracle builds and the host maps. Since task R40 (2026-10-20) resource_facts and resource_facts_from (the same walk: the languages per type and the VS_VERSIONINFO Translation pairs) are compared over every image of System32 and SysWOW64 by pe_resource_facts_host_oracle.rs: the (type, name, language) triples against EnumResourceLanguagesExW (a .mun-redirected image through its .mun), the version leaf against FindResourceW, the Translation parse against VerQueryValueW over the same bytes, and GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL) where it reads the file's own block",
    },
    Row {
        id: 3,
        name: "EXCEPTION",
        readers: &[
            reader("src/pe_exception.rs", "read_pe_exception_directory"),
            reader(
                "src/pe_exception.rs",
                "read_pe_exception_directory_from_memory",
            ),
            reader("src/winapi/unwind.rs", "rtl_lookup_function_entry"),
            reader("src/pe_exception.rs", "read_unwind_info"),
            reader("src/unwind.rs", "virtual_unwind"),
            reader("src/pe_exception.rs", "chain_parent"),
            reader("src/pe_seh.rs", "read_pe_seh_targets"),
        ],
        compared_by: &[
            oracle(
                "tests/pe_exception_host_oracle.rs",
                "every_runtime_function_we_read_is_the_one_the_host_unwinds_with",
            ),
            oracle(
                "tests/pe_exception_host_oracle.rs",
                "chain_parent_names_a_primary_for_every_chained_entry_and_the_host_answers_the_fragment",
            ),
            oracle(
                "tests/virtual_unwind_host_oracle.rs",
                "every_probed_frame_unwinds_as_the_host_unwinds_it",
            ),
            oracle(
                "tests/pe_exception_host_oracle.rs",
                "our_lookup_and_the_hosts_agree_at_the_edges_of_every_sixty_fourth_function",
            ),
            oracle(
                "tests/unwind_host_oracle.rs",
                "the_shim_and_the_host_find_the_same_runtime_function_for_every_probe",
            ),
            oracle(
                "tests/unwind_host_oracle.rs",
                "a_second_module_in_the_same_environment_is_answered_from_its_own_table",
            ),
            oracle(
                "tests/pe_seh_host_oracle.rs",
                "the_seh_reader_agrees_with_dumpbin_on_every_handler_and_scope_table",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "the table is read as the file stores it and compared entry for entry with RtlLookupFunctionTable; lookup_runtime_function is compared with RtlLookupFunctionEntry. The guest can call it: the RtlLookupFunctionEntry shim (winapi/unwind.rs) reads the same table out of guest memory, caches it per module base, and is compared with the host's own function probe for probe — the entry's address inside the mapped .pdata, the twelve bytes there, and *ImageBase. Since hardening wave 5 task 1 the UNWIND_INFO behind an entry is read too (read_unwind_info, pe_exception.rs) and followed by the unwinder (unwind.rs::virtual_unwind), compared frame by frame with the host's RtlVirtualUnwind on a synthetic stack (virtual_unwind_host_oracle.rs); RUNTIME_FUNCTION_INDIRECT is interpreted because the host interprets it. Task 7 added chain_parent (pe_exception.rs), the static reader of a fragment's chained UNWIND_INFO, compared on every chained entry of the sample with the host's RtlLookupFunctionEntry answering the fragment. Wave 6 task 11b added read_pe_seh_targets (pe_seh.rs): every primary's language handler and, where the handler's name, its code shape or the data's structure says so, its SCOPE_TABLE_AMD64 record by record — compared with dumpbin /unwindinfo run with each image's PDB beside it (pe_seh_host_oracle.rs)",
    },
    Row {
        id: 4,
        name: "SECURITY",
        readers: &[reader("src/pe_certificates.rs", "read_pe_certificates")],
        compared_by: &[
            oracle(
                "tests/pe_certificates_host_oracle.rs",
                "every_certificate_we_read_is_the_one_imagehlp_enumerates",
            ),
            oracle(
                "tests/pe_certificates_host_oracle.rs",
                "the_two_entry_fixture_is_walked_the_way_imagehlp_walks_it",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "a file offset, not an RVA: check_directories still skips it by index and PeImage never maps it; read_pe_certificates takes the file bytes and reads every WIN_CERTIFICATE header (dwLength, wRevision, wCertificateType) and where it sits, compared entry for entry with imagehlp's ImageEnumerateCertificates/ImageGetCertificateHeader/ImageGetCertificateData over the sample's signed images and a two-entry fixture. The certificate bytes are not interpreted and no signature is verified",
    },
    Row {
        id: 5,
        name: "BASERELOC",
        readers: &[
            reader("src/pe_relocations.rs", "relocation_blocks_of"),
            reader("src/pe_relocations.rs", "apply_relocations_recording"),
            reader("src/pe_image.rs", "relocate"),
        ],
        compared_by: &[
            oracle(
                "tests/pe_image_host_oracle.rs",
                "every_mapped_byte_matches_the_windows_loader",
            ),
            oracle(
                "tests/pe_image_host_oracle.rs",
                "every_corpus_file_the_host_maps_as_an_image_matches_byte_for_byte",
            ),
            oracle(
                "tests/loader_parity_oracle.rs",
                "leniency_fixtures_are_accepted_or_refused_as_the_host_accepts_or_refuses_them",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "since hardening wave 5 task 8 (2026-09-18) the walk is pe_relocations.rs, by ntdll's rule — (SizeOfBlock - 8) / 2 entries, no alignment, HIGH/LOW/HIGHADJ/HIGHLOW/DIR64 with the loader's arithmetic — and relocate calls it only away from the preferred base (PE1003); compared byte for byte with the host's image-resource mapping of every corpus file (1,006 files, 7.5 million sites on 2026-09-18, Engine.dll's unaligned blocks among them) and, at relocated sites, with the host's DONT_RESOLVE_DLL_REFERENCES load of each leniency fixture at both widths; is_relocatable reads the directory slot and never the blocks, so it is not listed as a reader",
    },
    Row {
        id: 6,
        name: "DEBUG",
        readers: &[
            reader("src/pe_debug.rs", "read_pe_debug_directory"),
            reader("src/pe_debug.rs", "read_pe_debug_directory_from_memory"),
        ],
        compared_by: &[oracle(
            "tests/pe_symbolizer_host_oracle.rs",
            "the_debug_directory_equals_the_hosts_entry_for_entry_and_its_codeview_is_the_symbolizers",
        )],
        refusal: None,
        status: Status::Compared,
        note: "read → compared 2026-09-18 (hardening wave 5, task 7): every IMAGE_DEBUG_DIRECTORY entry with its payload decoded by type (CodeView/RSDS, POGO, REPRO, VC_FEATURE, EX_DLLCHARACTERISTICS), entries capped at 64 and a payload at 64 KiB by name; the oracle compares every entry's fields with dbghelp's ImageDirectoryEntryToDataEx(IMAGE_DIRECTORY_ENTRY_DEBUG) on the four symbolizer modules and the RSDS key (GUID, age, path) with SymGetModuleInfoW64's PdbSig70/PdbAge/CVData — the host loader is no reference for a PDB's contents, but it is one for which PDB the image names. PeSymbolizer's private RSDS reader is gone; get_pdb_info answers from this reader, and since task R30.2 (2026-10-10) its CodeView-only filter is gone too: a payload the reader cannot read is its entry's DebugPayload::NotRead, a payload only in the file DebugPayload::FileOnly",
    },
    ignored(7, "ARCHITECTURE", "reserved by the format, always zero"),
    ignored(8, "GLOBALPTR", "IA64 only; always zero on x86"),
    Row {
        id: 9,
        name: "TLS",
        readers: &[
            reader("src/pe_image.rs", "tls_directory"),
            reader("src/pe_image.rs", "read_tls_callbacks"),
            reader("src/pe_image.rs", "tls_callbacks"),
        ],
        compared_by: &[
            oracle(
                "tests/pe_seeds_host_oracle.rs",
                "every_shipped_table_lands_in_code_and_the_tls_arrays_are_the_loaded_modules",
            ),
            oracle(
                "tests/pe_seeds_host_oracle.rs",
                "the_host_runs_the_fixtures_tls_callbacks_and_dispatches_over_its_tables",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "read → compared 2026-09-19 (wave 6, task 2): tls_directory reads the fixed part at the image's own pointer width and read_tls_callbacks the null-terminated array AddressOfCallBacks points at, bounded by MAX_TLS_CALLBACKS; tls_callbacks and pe_seeds::entry_points expose the array as seeds, each held to a code section. The oracle compares the array with the one the *really loaded* module holds (LoadLibraryW, through the relocation delta) on shlwapi.dll and dbghelp.dll — the two sample images with callbacks — and on the seeds.c fixture, whose two callbacks count their own invocations: the host ran each once for DLL_PROCESS_ATTACH and once per new thread. No callback runs under rdex; pe_process_host_oracle.rs::a_thirty_two_bit_tls_directory_is_read_at_its_own_width still checks the PE32 width against the image's own bytes",
    },
    Row {
        id: 10,
        name: "LOAD_CONFIG",
        readers: &[reader("src/pe_load_config.rs", "read_pe_load_config")],
        compared_by: &[
            oracle(
                "tests/pe_process_host_oracle.rs",
                "the_security_cookie_is_initialised_at_the_va_the_load_config_names_and_never_to_the_placeholder",
            ),
            oracle(
                "tests/pe_process_host_oracle.rs",
                "a_thirty_two_bit_load_config_names_a_cookie_that_peprocess_initialises_four_bytes_wide",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "read at the image's own width to the structure's own Size (not the directory's: SysWOW64 jscript9.dll declares 0x40 around a 0xC4-byte structure and Windows loads it); SecurityCookie is acted on — PeProcess::security_cookie initialises it as LdrpInitSecurityCookie does, deterministically, and the oracle requires host and rdex cookies both off the placeholder at the same VA at both widths; GuardFlags and the CFG table are read and compared with the host's mapping, not enforced; SEHandlerTable is read, not consulted. The oracle's own byte comparison still excludes the cookie bytes, by an offset stated independently of the reader",
    },
    ignored(
        11,
        "BOUND_IMPORT",
        "pe_imports.rs documents that bound imports are ignored, as Windows does for a stale bind; nothing reads the directory",
    ),
    Row {
        id: 12,
        name: "IAT",
        readers: &[
            reader("src/pe_imports.rs", "read_pe_imports"),
            reader("src/pe_imports.rs", "read_pe_imports_from_memory"),
            reader("src/pe_imports.rs", "iat_range"),
            reader("src/pe_imports_rebuild.rs", "rebuild_imports_from_memory"),
            reader("src/pe_imports_rebuild.rs", "find_iat_candidates"),
        ],
        compared_by: &[
            oracle(
                "tests/pe_process_host_oracle.rs",
                "the_import_slots_we_read_agree_with_the_linkers_own_iat_directory",
            ),
            oracle(
                "tests/imports_rebuild_test.rs",
                "every_system32_module_of_a_full_dump_rebuilds_the_imports_its_file_declares",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "the slots are still found by walking the import descriptors; since hardening wave 4 read_pe_imports reads this directory too and refuses an image whose slot lies outside it, naming the slot and the range (absent directory: no check, some linkers omit it). The oracle makes the same comparison from outside over four System32 DLLs, and its 32-bit sibling over the deep32 sample; the delay-load walk is not held to it. Since wave 6 task 7 the directory is exposed as iat_range / iat_range_from_memory and is what rebuild_imports_from_memory reads a dumped module's imports back from, by address through the loaded modules' exports; the second oracle destroys every System32 module's descriptors and directory slots in a full dump of the test process and rebuilds 5,449 slots equal to the files' imports followed to the end, and find_iat_candidates finds each IAT again with the directory gone",
    },
    Row {
        id: 13,
        name: "DELAY_IMPORT",
        readers: &[
            reader("src/pe_imports.rs", "read_pe_delay_imports"),
            reader("src/pe_imports.rs", "read_pe_delay_imports_from_memory"),
            reader(
                "src/pe_imports_rebuild.rs",
                "rebuild_delay_imports_from_memory",
            ),
        ],
        compared_by: &[
            oracle(
                "tests/imports_rebuild_test.rs",
                "every_system32_module_of_a_full_dump_rebuilds_the_imports_its_file_declares",
            ),
            oracle(
                "tests/pe_imports_memory_host_oracle.rs",
                "every_system32_module_of_a_full_dump_reads_the_imports_its_file_declares",
            ),
            oracle(
                "tests/pe_imports_memory_host_oracle.rs",
                "the_core_reads_what_objects_import_reader_reads_on_every_system_image",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "presence counted by RVA (data_directory_rva), as for IMPORT; enumerated and optionally bound. pe_process_host_oracle.rs reads the directory itself, to forgive the host's hardening of the delay IAT pages. Compared since wave 6 task 7: rebuild_delay_imports_from_memory reads every descriptor's IAT out of a full dump of the test process — a snapped slot by address through the loaded modules' exports, an unsnapped one through the descriptor's own name table — and the oracle holds 777 slots (85 snapped by the delay helper) to read_pe_delay_imports on the file and to the export the slot's address is. Since task R2 (2026-09-23) read_pe_delay_imports_from_memory is the file reader's core over guest memory, names from the descriptors' own name tables whatever the slots hold; the second oracle holds it to the file for every System32 module of a full dump (3,328 delay-load imports in 15 modules, equal)",
    },
    Row {
        id: 14,
        name: "COM_DESCRIPTOR",
        readers: &[
            reader("src/pe_clr.rs", "read_clr_header"),
            reader("src/clr_metadata/mod.rs", "read_managed_image"),
            reader("src/clr_metadata/mod.rs", "ClrHeader::read_metadata"),
            reader("src/clr_metadata/mod.rs", "read_clr_metadata"),
            reader("src/clr_metadata/mod.rs", "read_type_specs"),
            reader("src/clr_metadata/mod.rs", "read_clr_type_specs"),
            reader("src/clr_metadata/interop.rs", "read_interop"),
            reader("src/clr_metadata/interop.rs", "read_clr_interop"),
        ],
        compared_by: &[
            oracle(
                "tests/pe_provenance_host_oracle.rs",
                "the_clr_header_equals_image_directory_entry_to_data_ex_on_a_managed_image",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "the_fixture_equals_the_hosts_reader_row_for_row",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "every_shipped_managed_assembly_equals_the_hosts_reader_row_for_row",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "every_signature_of_the_fixture_decodes_as_the_hosts_decoder_does",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "every_signature_of_the_shipped_assemblies_decodes_as_the_hosts_decoder_does",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "every_signature_of_the_pinned_winmd_files_decodes_as_the_hosts_decoder_does",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "every_interop_row_and_value_of_the_fixture_equals_the_hosts_reader",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "every_interop_row_and_value_of_the_shipped_assemblies_equals_the_hosts_reader",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "every_interop_row_and_value_of_the_pinned_winmd_files_equals_the_hosts_reader",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "attribute_values_at_every_boundary_decode_as_the_hosts_decoder_does",
            ),
            oracle(
                "tests/clr_metadata_host_oracle.rs",
                "interop_rows_ecma_forbids_are_withheld_by_name_where_srm_answers_per_lookup",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "two answers on purpose (wave 6 task 4, VectRE item 8): the reader reads the IMAGE_COR20_HEADER from the file — cb, runtime version, MetaData, Flags, the entry point, the six other directories — and the oracle compares every field with ImageDirectoryEntryToDataEx's bytes on the managed image the host mapped (mscorlib.dll), while PeImage::load still refuses a managed image by name (pe_image.rs check_not_managed, PE0006: the entry point is a stub for the runtime and the program is IL), and PeInspect::from_bytes no longer refuses it, so PeInspect::clr_header is how a consumer says .NET before trying to load. Since wave 6 task 12 (2026-09-22) the header has its second reader: clr_metadata.rs follows MetaData to the BSJB root and reads the streams, the row-count vector with every column width it implies, and the Module, TypeRef, TypeDef, Field, MethodDef (with the IL method header), Param, GenericParam, MemberRef, CustomAttribute, Assembly, AssemblyRef and NestedClass rows, every count under a MAX_CLR_* ceiling and every refusal a named ClrMetadataError (PE0100..PE0102); clr_metadata_host_oracle.rs compares every row, name, flag and blob and every table's row count, row size and offset with System.Reflection.Metadata on the C# fixture's four builds and on the host's 481 shipped managed assemblies, zero lines apart. The directory is present in no sample image (0/9), which is why the row was refused-by-design with no presence count until a reader existed — the comparison runs on an off-sample image, mscorlib.dll, and the census denominator does not count it. Since task R9 slice T1 (2026-09-24) the TypeSpec rows are read too, beside ManagedImage (read_type_specs), and every Field, MethodDef, MemberRef and TypeSpec signature decodes to a tree (clr_metadata/sig.rs) held to SRM's SignatureDecoder on the fixture, the shipped assemblies and both pinned winmd files, zero lines apart. Since task R9 slice T2 (2026-09-27) the interop tables are read beside ManagedImage too (clr_metadata/interop.rs read_interop: ModuleRef, ImplMap with its PInvokeAttributes, ClassLayout, FieldLayout, Constant; Param and TypeDef layout bits as accessors), and every Constant and CustomAttribute value decodes (clr_metadata/attributes.rs), held to SRM's GetImport, GetLayout, GetOffset, GetDefaultValue, Parameter.Attributes, ReadConstant and CustomAttribute.DecodeValue on the fixture, the shipped assemblies, both pinned winmd files and 5,274 attribute values in an image SRM's MetadataBuilder writes, zero lines apart; an interop entry ECMA-335 forbids (a key two rows name, a size or offset past i32::MAX) is withheld from its lookup and named (PE0133), every other row read, compared with SRM's per-lookup answers on a second MetadataBuilder image",
    },
    ignored(15, "RESERVED", "reserved by the format, always zero"),
];

/// Every official `MINIDUMP_STREAM_TYPE` from 3 to 24. Types 0-2
/// (`UnusedStream`, `ReservedStream0/1`) are not structures — 0 is the padding
/// `dbghelp` leaves in the directory — and are reported beside the table rather
/// than in it. Extension streams (Breakpad, Crashpad, Windows CE) are outside
/// the population; one that turns up in a fixture is printed and counted as
/// ignored, because a stream the table does not name is ignored by definition.
const STREAM_TABLE: [Row; 22] = [
    Row {
        id: 3,
        name: "ThreadListStream",
        readers: &[
            reader("src/minidump_loader.rs", "from_handle"),
            reader("src/minidump_loader.rs", "get_thread_context"),
            reader("src/minidump_loader.rs", "get_teb_address"),
            reader("src/minidump_loader.rs", "process_environment_blocks"),
        ],
        compared_by: &[
            oracle(
                "tests/minidump_host_oracle.rs",
                "every_general_purpose_register_is_the_one_the_host_reports",
            ),
            oracle(
                "tests/minidump_host_oracle.rs",
                "the_teb_is_the_one_the_host_reports_for_that_thread",
            ),
            oracle(
                "tests/peb_teb_host_oracle.rs",
                "both_worlds_are_the_oses_for_every_writer_shape",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "",
    },
    Row {
        id: 4,
        name: "ModuleListStream",
        readers: &[reader("src/minidump_loader.rs", "from_handle")],
        compared_by: &[oracle(
            "tests/minidump_host_oracle.rs",
            "every_module_loaded_across_the_dump_is_in_it_at_the_hosts_base_and_size",
        )],
        refusal: None,
        status: Status::Compared,
        note: "",
    },
    Row {
        id: 5,
        name: "MemoryListStream",
        readers: &[reader("src/minidump_memory.rs", "MinidumpMemory::new")],
        compared_by: &[oracle(
            "tests/minidump_host_oracle.rs",
            "every_offered_readable_range_is_captured_byte_for_byte",
        )],
        refusal: None,
        status: Status::Compared,
        note: "",
    },
    Row {
        id: 6,
        name: "ExceptionStream",
        readers: &[
            reader("src/minidump_loader.rs", "exception"),
            reader("src/minidump_loader.rs", "get_thread_context"),
        ],
        compared_by: &[
            oracle(
                "tests/minidump_exception_host_oracle.rs",
                "the_exception_record_is_the_one_the_handler_saw",
            ),
            oracle(
                "tests/minidump_exception_host_oracle.rs",
                "the_faulting_threads_context_is_the_one_at_the_fault",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "written only when the writer is handed an exception record (a crash dump from WER has one; no census fixture does, so the row is compared but never present here). The record (thread, code, flags, address, ExceptionInformation[..NumberParameters]) is exception(); the stream's own context of the faulting thread is what get_thread_context returns for that thread, in preference to the thread list's copy, whose RIP is inside the writer. The oracle raises the exception itself and writes the dump from inside a vectored handler",
    },
    Row {
        id: 7,
        name: "SystemInfoStream",
        readers: &[reader("src/minidump_loader.rs", "architecture_of")],
        compared_by: &[oracle(
            "tests/wow64_host_oracle.rs",
            "a_32_bit_written_dump_of_a_wow64_process_is_read_as_x86",
        )],
        refusal: None,
        status: Status::Compared,
        note: "processor_architecture only; the OS version, CPU vendor and feature bits in the same stream are not read",
    },
    ignored(
        8,
        "ThreadExListStream",
        "MINIDUMP_THREAD_EX is MINIDUMP_THREAD plus one MINIDUMP_MEMORY_DESCRIPTOR BackingStore (minidumpapiset.h), which x86-64 has no register backing store to fill; MiniDumpWriteDump writes ThreadListStream here and no fixture carries this one. A UserStreamParam can carry any stream type, this included; not read",
    ),
    Row {
        id: 9,
        name: "Memory64ListStream",
        readers: &[reader("src/minidump_memory.rs", "MinidumpMemory::new")],
        compared_by: &[oracle(
            "tests/win32_join_oracle.rs",
            "a_function_runs_out_of_a_minidump_and_agrees_with_a_real_32_bit_thread",
        )],
        refusal: None,
        status: Status::Compared,
        note: "present only in a MiniDumpWithFullMemory dump; the join oracle runs code out of one against a live thread, which is the comparison",
    },
    Row {
        id: 10,
        name: "CommentStreamA",
        readers: &[
            reader("src/minidump_loader.rs", "comments"),
            reader("src/minidump_streams.rs", "parse_comment_stream_a"),
        ],
        compared_by: &[oracle(
            "tests/minidump_streams_host_oracle.rs",
            "the_comment_streams_the_writer_was_handed_read_back_as_written",
        )],
        refusal: None,
        status: Status::Compared,
        note: "not written by MiniDumpWriteDump on its own: a caller supplies one as a MINIDUMP_USER_STREAM through UserStreamParam, and no census fixture passes one, so the row is never present here. comments() returns the text to its first NUL, refusing bytes that are not UTF-8 (the ANSI code page is not recorded) and anything above MAX_COMMENT_STREAM_SIZE. Wave 6 task 8, fix round 1 (review M7, the controller's ruling): compared, because the oracle reads what the host's dbghelp wrote — the test hands MiniDumpWriteDump both comments as user streams and the loader reads the file the writer produced, the same shape as ThreadNames and UnloadedModuleList; present-and-not-UTF-8 is a named Err, not the None of absence",
    },
    Row {
        id: 11,
        name: "CommentStreamW",
        readers: &[
            reader("src/minidump_loader.rs", "comments"),
            reader("src/minidump_streams.rs", "parse_comment_stream_w"),
        ],
        compared_by: &[oracle(
            "tests/minidump_streams_host_oracle.rs",
            "the_comment_streams_the_writer_was_handed_read_back_as_written",
        )],
        refusal: None,
        status: Status::Compared,
        note: "as CommentStreamA: a user stream only, present in no census fixture; UTF-16 to its first NUL unit, an odd length or an unpaired surrogate refused by name",
    },
    Row {
        id: 12,
        name: "HandleDataStream",
        readers: &[reader("src/minidump_loader.rs", "handles")],
        compared_by: &[
            oracle(
                "tests/minidump_streams_host_oracle.rs",
                "the_event_mutex_and_semaphore_this_test_created_are_in_the_dumps_handle_table_as_the_host_names_them",
            ),
            oracle(
                "tests/minidump_streams_host_oracle.rs",
                "the_dumps_handles_seed_the_environments_object_table_at_the_values_the_process_held",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "MiniDumpWithHandleData; every descriptor's handle, type name, object name, attributes and granted access, against NtQueryObject on an event, a mutex and a semaphore the oracle itself created (the 40-byte descriptor this host writes; the 32-byte one is a fixture in minidump_handles_token_test.rs). The table seeds the emulated object table through ProcessTrait::handles at install, so a HANDLE the dump's memory holds resolves to its kind and name; an event's signalled state and a mutex's owner are not read (the object-info payload lies outside the stream) and are seeded unsignalled and unowned by documented choice",
    },
    Row {
        id: 13,
        name: "FunctionTable",
        readers: &[
            reader("src/minidump_loader.rs", "dynamic_function_tables"),
            reader("src/minidump_streams.rs", "parse_function_table_stream"),
        ],
        compared_by: &[
            oracle(
                "tests/minidump_streams_host_oracle.rs",
                "the_function_tables_this_test_registered_are_in_the_dump_with_their_ranges_and_entries",
            ),
            oracle(
                "tests/minidump_streams_host_oracle.rs",
                "the_shim_answers_a_control_pc_in_the_registered_table_as_the_host_did",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "written in every fixture, MiniDumpNormal included; the strides come from the stream's own header and an entry stride other than x64's twelve is refused by number. The oracle registers two overlapping tables with RtlAddFunctionTable, checks the dump lists them in registration order with the ranges the host computed and the arrays' own addresses, and runs the RtlLookupFunctionEntry shim out of the dump against the host's answers. The static .pdata it complements is PE row 3",
    },
    Row {
        id: 14,
        name: "UnloadedModuleListStream",
        readers: &[reader("src/minidump_loader.rs", "unloaded_modules")],
        compared_by: &[oracle(
            "tests/minidump_streams_host_oracle.rs",
            "the_dll_this_test_loaded_and_freed_is_in_the_unloaded_list_at_its_base_and_size",
        )],
        refusal: None,
        status: Status::Compared,
        note: "MiniDumpWithUnloadedModules; name, base and size of every entry, against a DLL the oracle itself loaded and freed. find_module_for_address does not consult it: an address in an unloaded module still resolves to no module",
    },
    Row {
        id: 15,
        name: "MiscInfoStream",
        readers: &[
            reader("src/minidump_loader.rs", "misc_info"),
            reader("src/minidump_streams.rs", "parse_misc_info"),
            reader("src/minidump_loader.rs", "get_thread_context"),
        ],
        compared_by: &[oracle(
            "tests/minidump_streams_host_oracle.rs",
            "the_misc_info_is_this_process_by_its_id_and_its_times",
        )],
        refusal: None,
        status: Status::Compared,
        note: "wave 6 task 8: parse_misc_info reads MINIDUMP_MISC_INFO through _3's ProtectedProcess by SizeOfInfo and honours Flags1 field by field; the process id against GetCurrentProcessId, the creation time to the second and the user and kernel seconds bracketed by GetProcessTimes before and after the dump. The processor MHz, integrity level and execute flags are read and not compared; the time zone and the _4/_5 build strings and XSTATE are not read. The minidump crate's own parse is still handed to its context reader",
    },
    Row {
        id: 16,
        name: "MemoryInfoListStream",
        readers: &[
            reader("src/minidump_loader.rs", "from_handle"),
            reader("src/minidump_memory.rs", "MinidumpMemory::new"),
        ],
        compared_by: &[oracle(
            "tests/minidump_host_oracle.rs",
            "a_captured_range_answers_to_the_protection_the_host_reports",
        )],
        refusal: None,
        status: Status::Compared,
        note: "",
    },
    Row {
        id: 17,
        name: "ThreadInfoListStream",
        readers: &[reader("src/minidump_loader.rs", "thread_info")],
        compared_by: &[
            oracle(
                "tests/minidump_streams_host_oracle.rs",
                "this_threads_info_in_the_dump_is_what_the_host_reports",
            ),
            oracle(
                "tests/minidump_streams_host_oracle.rs",
                "the_writing_thread_carries_its_flag_in_a_dump_its_writer_is_in",
            ),
        ],
        refusal: None,
        status: Status::Compared,
        note: "MiniDumpWithThreadInfo (measured: MiniDumpNormal alone does not write it); the minidump crate parses it. The oracle's own thread: start address against NtQueryInformationThread, creation time exactly, kernel and user times between GetThreadTimes before and after, affinity, and no WRITING_THREAD flag on any of its threads (since wave 6 task G1 a helper process writes it, so the writer is not in it). The WRITING_THREAD flag itself is compared on the helper's dump of itself: exactly one thread carries it, and it is the thread id the helper reported as the caller of MiniDumpWriteDump (G1 fix round 1)",
    },
    ignored(
        18,
        "HandleOperationListStream",
        "never written without a handle trace",
    ),
    Row {
        id: 19,
        name: "TokenStream",
        readers: &[reader("src/minidump_loader.rs", "token")],
        compared_by: &[oracle(
            "tests/minidump_streams_host_oracle.rs",
            "the_dumps_token_is_the_one_the_host_reports_for_this_process",
        )],
        refusal: None,
        status: Status::Compared,
        note: "MiniDumpWithTokenInformation; the minidump crate does not parse it, so the raw bytes are read: TokenUser (SID and attributes) and TokenGroups (every SID with its attributes, in order) out of the writer's undocumented blob table, against GetTokenInformation on the oracle's own process token rendered by ConvertSidToStringSidW, and the header's TokenId against the process id. The other five blobs (type or session word, primary group, privileges, statistics, and eight zero bytes) are not read; no shim yet answers a guest's token query from it",
    },
    ignored(
        20,
        "JavaScriptDataStream",
        "not written into any fixture here; minidumpapiset.h documents no MINIDUMP_TYPE flag or writer for it, and a MINIDUMP_USER_STREAM through UserStreamParam can carry any Type; not read",
    ),
    Row {
        id: 21,
        name: "SystemMemoryInfoStream",
        readers: &[
            reader("src/minidump_loader.rs", "system_memory_info"),
            reader("src/minidump_streams.rs", "parse_system_memory_info"),
        ],
        compared_by: &[oracle(
            "tests/minidump_streams_host_oracle.rs",
            "the_system_memory_info_is_what_the_host_reports",
        )],
        refusal: None,
        status: Status::Compared,
        note: "written unconditionally by a modern dbghelp, at Revision 2 with a PerfInfo tail its flags announce; the basic block is compared with GetSystemInfo and GlobalMemoryStatusEx field for field and the commit limit is bracketed, while the cache and performance counters are read and not compared",
    },
    Row {
        id: 22,
        name: "ProcessVmCountersStream",
        readers: &[
            reader("src/minidump_loader.rs", "process_vm_counters"),
            reader("src/minidump_streams.rs", "parse_process_vm_counters"),
        ],
        compared_by: &[oracle(
            "tests/minidump_streams_host_oracle.rs",
            "the_process_vm_counters_are_bracketed_by_the_hosts_reads",
        )],
        refusal: None,
        status: Status::Compared,
        note: "written unconditionally by a modern dbghelp; revision 1 and 2 layouts, the revision-2 tails by their flags. The monotone counters (page faults, every peak) sit between GetProcessMemoryInfo's reads before and after the dump; the working set is held to its peak rather than bracketed, because the OS may trim it",
    },
    ignored(23, "IptTraceStream", "never written without an IPT trace"),
    Row {
        id: 24,
        name: "ThreadNamesStream",
        readers: &[reader("src/minidump_loader.rs", "thread_names")],
        compared_by: &[oracle(
            "tests/minidump_streams_host_oracle.rs",
            "the_thread_this_test_named_is_named_in_the_dump_with_the_description_the_host_kept",
        )],
        refusal: None,
        status: Status::Compared,
        note: "written by every modern dbghelp, MiniDumpNormal included; the oracle's own thread describes itself and reads the description back through GetThreadDescription before the dump",
    },
];

/// The eight PE host oracles whose module lists the sample is the union of,
/// each with the `const` that *is* its list. Its own constant, not derived
/// from [`PE_SAMPLE`]: the first draft of the reverse check read the oracle
/// list off the sample, and dropping the one image
/// `pe_process_host_oracle.rs` contributes also dropped that file from the
/// scan, so the check stayed green with the image gone.
///
/// The list constant is named so that only the images an oracle *compares*
/// are read back — a `"dbghelp.dll"` handed to `LoadLibraryW` by a helper
/// elsewhere in the file is not a compared image and must not be demanded of
/// the sample. `pe_process_host_oracle.rs`'s `WOW64_MODULES` is deliberately
/// not listed: those are the `SysWOW64` images of the PE32 experiment, and
/// the census samples `System32`. `pe_exception_host_oracle.rs`'s list
/// mirrors `pe_process_host_oracle.rs`'s entry for entry, so adding it added
/// no image to the sample — it is listed so the union check reads that rather
/// than trusts it. `unwind_host_oracle.rs` (wave 4) mirrors the same four
/// again, for the same reason and with the same effect. `pe_certificates_host_oracle.rs`'s
/// list is the four of `pe_image_host_oracle.rs` plus `esent.dll` from
/// `pe_process_host_oracle.rs`, chosen from the sample so that it, too, added
/// nothing; it is listed for the same reason. `pe_resources_host_oracle.rs`
/// (task 6) mirrors `pe_process_host_oracle.rs` entry for entry, like the
/// exception and unwind oracles, and is listed for the same reason; so does
/// `virtual_unwind_host_oracle.rs` (wave 5 task 1). `loader_parity_oracle.rs`
/// (wave 5 task 8) enumerates `System32` and `SysWOW64` at run time and so
/// has no module list of its own beyond the two anchors its
/// `REFERENCE_MODULES` always includes, both already in the sample.
/// `pe_seeds_host_oracle.rs` (wave 6 task 2) names the four of
/// `pe_process_host_oracle.rs`, the two symbolizer modules that carry TLS
/// callbacks (`shlwapi.dll`, `dbghelp.dll`), and one image of its own —
/// `appverifUI.dll`, which had XFG hashes when it came (42 of 45 CFG entries,
/// measured 2026-09-19; the SDK build of 2026-11-04 has none) — which joined
/// the sample with it; every directory it declares is one the census already
/// classifies, so `pe_ignored` stayed 0. Its XFG leg now reads the SDK's
/// `dxil.dll`, a `const` of its own, off-sample by choice: no `System32` image
/// on this host has an XFG hash, and these counts stay over what Windows
/// delivers. `pe_cxx_eh_host_oracle.rs` (wave
/// 6 task 3) names the four CRT images — `vcruntime140.dll`,
/// `vcruntime140_1.dll`, `msvcp140.dll`, `ucrtbase.dll` — which joined the
/// sample with it; every directory they declare is one the census already
/// classifies (measured: `pe_ignored` stayed 0).
/// classifies, so `pe_ignored` stayed 0.
const PE_ORACLES: [(&str, &str); 16] = [
    ("tests/pe_image_host_oracle.rs", "REFERENCE_MODULES"),
    ("tests/pe_process_host_oracle.rs", "REFERENCE_MODULES"),
    ("tests/pe_symbolizer_host_oracle.rs", "MODULES"),
    ("tests/pe_exception_host_oracle.rs", "REFERENCE_MODULES"),
    ("tests/unwind_host_oracle.rs", "REFERENCE_MODULES"),
    ("tests/pe_certificates_host_oracle.rs", "REFERENCE_MODULES"),
    ("tests/pe_resources_host_oracle.rs", "REFERENCE_MODULES"),
    ("tests/virtual_unwind_host_oracle.rs", "REFERENCE_MODULES"),
    ("tests/loader_parity_oracle.rs", "REFERENCE_MODULES"),
    ("tests/pe_seeds_host_oracle.rs", "REFERENCE_MODULES"),
    // Its `REFERENCE_MODULES` are the nine sample images; two of its legs
    // compare **off-sample** images the list does not name and this census
    // does not count: the CLR header on `mscorlib.dll` (the managed image
    // the host maps — no sample carries a COM descriptor) and the DVRT on
    // `ntoskrnl.exe` (the one image on the host with retpoline relocations).
    // Written here so the exception sits beside the rule (fix round 1, L7).
    ("tests/pe_provenance_host_oracle.rs", "REFERENCE_MODULES"),
    ("tests/pe_cxx_eh_host_oracle.rs", "REFERENCE_MODULES"),
    // Wave 6 task 6 (type recovery): the four PE oracles share, plus three
    // with rich C++ RTTI that joined the sample with it — `msvcp140.dll`
    // (the redistributable: optional, a host may lack it), `combase.dll`
    // and `d3d11.dll`. Its `WOW64_MODULES` are the `SysWOW64` twins and,
    // like `pe_process_host_oracle.rs`'s, are not sampled: the census
    // samples `System32`.
    ("tests/rtti_host_oracle.rs", "REFERENCE_MODULES"),
    // Wave 6 task 6b (pointer tables): its jump-table leg reads the four
    // images the PE oracles share, each with a floor per table kind. Its
    // COM leg reads `combase.dll` (already sampled) and `msxml6.dll`,
    // which is off-sample and not in this list: the census counts the
    // directories of the images the jump-table leg holds to `.pdata`.
    ("tests/pointer_tables_host_oracle.rs", "DLL_FLOORS"),
    // Wave 6 task 11 (the symbol map without a PDB): the System32 modules
    // whose PDB this host's store holds — six already sampled, plus
    // `kernelbase.dll` and `user32.dll`, which joined the sample with it.
    // Its `WOW64_MODULES` are `SysWOW64` twins and, like the other
    // oracles', are not sampled.
    ("tests/function_map_host_oracle.rs", "REFERENCE_MODULES"),
    // Wave 6 task 11b (the SEH reader held to `dumpbin /unwindinfo`): the
    // same eight modules as the function-map oracle, all already sampled.
    ("tests/pe_seh_host_oracle.rs", "REFERENCE_MODULES"),
];

/// The images the PE half counts presence over: the union of the module lists
/// the ten PE host oracles already compare, so the census's denominator is
/// the same set of files those comparisons are made on. Each entry names the
/// oracle it is taken from and [`the_pe_sample_is_the_union_of_the_oracles_own_lists`]
/// greps it out of that oracle's list constant (the one [`PE_ORACLES`] names,
/// not the whole file), and greps every image the five lists name back out of
/// the sample.
const PE_SAMPLE: &[(&str, &str)] = &[
    (
        "C:\\Windows\\System32\\wintrust.dll",
        "tests/pe_image_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\netapi32.dll",
        "tests/pe_image_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\dbghelp.dll",
        "tests/pe_image_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\winhttp.dll",
        "tests/pe_image_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\esent.dll",
        "tests/pe_process_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\kernel32.dll",
        "tests/pe_symbolizer_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\ntdll.dll",
        "tests/pe_symbolizer_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\advapi32.dll",
        "tests/pe_symbolizer_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\shlwapi.dll",
        "tests/pe_symbolizer_host_oracle.rs",
    ),
    // Optional: it comes with the SDK's Application Verifier (fix round 1,
    // L11). Absent, the presence counts run over the nine others and say so;
    // the oracle skips it by name in lenient mode and fails under its strict
    // variable.
    (
        "C:\\Windows\\System32\\appverifUI.dll",
        "tests/pe_seeds_host_oracle.rs",
    ),
    // Wave 6 task 3: the CRT itself, the second leg of the C++ EH oracle.
    (
        "C:\\Windows\\System32\\vcruntime140.dll",
        "tests/pe_cxx_eh_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\vcruntime140_1.dll",
        "tests/pe_cxx_eh_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\msvcp140.dll",
        "tests/pe_cxx_eh_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\ucrtbase.dll",
        "tests/pe_cxx_eh_host_oracle.rs",
    ),
    // Wave 6 task 6: the images of the type-recovery oracle that the
    // sample did not already carry. Its list also names msvcp140.dll,
    // which task 3 entered above - the sample is a set of images, each
    // attributed to one oracle, and both oracles grep it back out.
    (
        "C:\\Windows\\System32\\combase.dll",
        "tests/rtti_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\d3d11.dll",
        "tests/rtti_host_oracle.rs",
    ),
    // Fix round 1: the adversarial seat's binary, now the type-recovery
    // oracle's — the richest C++ RTTI on this host and the image whose x86
    // twin has no `.rdata` at all. Optional, like `msvcp140.dll`: a host
    // without MFC has neither.
    (
        "C:\\Windows\\System32\\mfc140u.dll",
        "tests/rtti_host_oracle.rs",
    ),
    // Wave 6 task 11: the two images of the function-map oracle the sample
    // did not already carry.
    (
        "C:\\Windows\\System32\\kernelbase.dll",
        "tests/function_map_host_oracle.rs",
    ),
    (
        "C:\\Windows\\System32\\user32.dll",
        "tests/function_map_host_oracle.rs",
    ),
];

/// The sample images a host may lack — the seeds oracle's `appverifUI.dll`
/// and the type-recovery oracle's `msvcp140.dll` (the VC redistributable).
const PE_SAMPLE_OPTIONAL: &[&str] = &[
    "C:\\Windows\\System32\\appverifUI.dll",
    "C:\\Windows\\System32\\msvcp140.dll",
    "C:\\Windows\\System32\\mfc140u.dll",
];

// ===========================================================================
// The ratchets
// ===========================================================================

/// Directories `rdex` reads or refuses by name: every `PE_TABLE` row whose
/// status is not `ignored`.
///
/// **12, measured 2026-09-18** by this test's own printout on the tree that
/// merged hardening wave 4 tasks 4, 5 and 6: `EXPORT`, `IMPORT`, `RESOURCE`,
/// `EXCEPTION`, `SECURITY`, `BASERELOC`, `LOAD_CONFIG`, `IAT` (compared),
/// `DEBUG`, `TLS`, `DELAY_IMPORT` (read, not compared), `COM_DESCRIPTOR`
/// (refused). It was 7 from 2026-09-17, when the file was added, 8 when
/// `EXCEPTION` got its reader, 9 when `LOAD_CONFIG` got one
/// (`pe_load_config.rs`, task 5), 11 when task 4 gave `SECURITY` a reader
/// (`pe_certificates.rs`) and an oracle and made `read_pe_imports` read `IAT`
/// as a check on its own walk, and 12 when task 6 gave `RESOURCE` a reader
/// (`pe_resources.rs`) and `pe_resources_host_oracle.rs` compared it and the
/// `FindResource` shims with the host's own loader. Still 12 after hardening
/// wave 5 task 7 (2026-09-18), which moved `DEBUG` from read to compared,
/// after wave 6 task 2 (2026-09-19), which moved `TLS` the same way, and
/// after wave 6 task 4 (2026-09-19), which moved `COM_DESCRIPTOR` from
/// refused to compared (`pe_clr.rs` reads it, `pe_provenance_host_oracle.rs`
/// compares it with `ImageDirectoryEntryToDataEx`; `load` still refuses) —
/// a row's status changing is not a row joining the count. Raise it in the
/// commit that adds a reader; a floor below the count tolerates deleting
/// one in silence, and the printout says `is N, measured M` when that is
/// so.
const PE_CLASSIFIED_FLOOR: usize = 12;

/// Directories present in at least one sample image and classified `ignored`.
///
/// The number this census exists to keep at zero: a directory a real DLL
/// carries that no code path reads or refuses is a claim nobody made. It is
/// zero at last, and this is the true number rather than a green run: **0,
/// measured 2026-09-18** over the nine `PE_SAMPLE` images. It was 5 when the
/// file landed on 2026-09-17; 3 `EXCEPTION` (9/9) left the list when
/// `pe_exception.rs` gave it a reader and `pe_exception_host_oracle.rs`
/// compared that reader with the host's unwinder; in hardening wave 4, 10
/// `LOAD_CONFIG` (9/9) left it when `pe_load_config.rs` gave it a reader and
/// `pe_process_host_oracle.rs` compared the cookie it initialises with the
/// host's (task 5), 4 `SECURITY` (8/9 — `esent.dll` is unsigned) and 12 `IAT`
/// (8/9 — `ntdll.dll` imports nothing) left it when task 4 gave `SECURITY` a
/// reader (`pe_certificates.rs`) compared with `imagehlp` and made
/// `read_pe_imports` hold its slots to `IAT`, which the process oracle already
/// compared from outside, and 2 `RESOURCE` (9/9) — the last one — left it
/// when task 6 gave it `pe_resources.rs` and `pe_resources_host_oracle.rs`
/// compared the reader and the `FindResource` shims with the host's own
/// loader. `BOUND_IMPORT` (11), `ARCHITECTURE` (7), `GLOBALPTR` (8) and
/// `RESERVED` (15) are ignored too but present in no sample image, so they do
/// not count against the cap; they would the day a sample carries one.
///
/// Lower it in the commit that adds a reader or a refusal. A cap above the
/// measurement tolerates a new ignored directory in silence, and the printout
/// says `is N, measured M` when that is so.
const PE_IGNORED_CAP: usize = 0;

/// Streams `rdex` reads or refuses by name: every `STREAM_TABLE` row whose
/// status is not `ignored`.
///
/// **16, measured 2026-09-18** by this test's own printout on the tree that
/// merged hardening wave 4 tasks 7 and 8: `ThreadList`, `ModuleList`,
/// `MemoryList`, `Exception`, `SystemInfo`, `Memory64List`, `HandleData`,
/// `FunctionTable`, `UnloadedModuleList`, `MemoryInfoList`,
/// `ThreadInfoList`, `Token`, `SystemMemoryInfo`, `ProcessVmCounters`,
/// `ThreadNames` (compared) and `MiscInfo` (read, not compared until wave
/// 6 task 8, compared since). Was 7,
/// measured 2026-09-17; hardening wave 3 task 5 added `UnloadedModuleList`
/// and `ThreadNames`, each against a state the oracle's own process chose,
/// task 6 added `Exception`, against an exception the oracle's own thread
/// raised and wrote the dump from inside of; wave 4 task 7 added
/// `FunctionTable`, `ThreadInfoList`, `SystemMemoryInfo` and
/// `ProcessVmCounters` (10 → 14), each against the process that wrote the
/// dump — two tables it registered, its own thread's times, the machine's
/// `GetSystemInfo` and `GlobalMemoryStatusEx`, and its own
/// `GetProcessMemoryInfo` read before and after — and task 8 added `HandleData` (`handles`, which also seeds the
/// emulated object table) and `Token` (`token`) (14 → 16), against handles
/// the oracle's own process created and the token it runs under. Same rule
/// as [`PE_CLASSIFIED_FLOOR`].
///
/// **18, measured 2026-09-21** on wave 6 task 8's tree: `CommentStreamA`
/// and `CommentStreamW` went from ignored to read (16 → 18) — this count is
/// of rows, present or not, so a stream no fixture carries still moves it —
/// and `MiscInfo` went from read to compared (against
/// `GetCurrentProcessId` and `GetProcessTimes`), which moves no count. The
/// two comment streams are present in none of the three fixtures (only a
/// caller's `UserStreamParam` writes them), so [`STREAM_IGNORED_CAP`] does
/// not see them.
const STREAM_CLASSIFIED_FLOOR: usize = 18;

/// Streams present in at least one fixture dump and classified `ignored`.
///
/// **0, measured 2026-09-18** over the three fixtures `census::DUMP_FIXTURES`
/// writes of this test process, on the tree that merged hardening wave 4
/// tasks 7 and 8 — the minidump half of H8 is closed. It was 6 earlier the
/// same day: 13 `FunctionTable` (3/3), 17 `ThreadInfoList` (1/3, the
/// `MiniDumpWithThreadInfo` fixture), 21 `SystemMemoryInfo` (3/3) and 22
/// `ProcessVmCounters` (3/3) left the list when task 7 gave each a reader and
/// an oracle (`minidump_streams_host_oracle.rs`, against the process that
/// wrote the dump), and 12 `HandleData` and 19 `Token` — the two that appear
/// only with the flags an analyst's full dump carries
/// (`MiniDumpWithHandleData`, `MiniDumpWithTokenInformation`) — left it when
/// task 8 gave each a reader and an oracle in the same file. `ExceptionStream`
/// (6) is read and compared since hardening wave 3 task 6, and it never
/// counted here either way: no census fixture is a crash dump, so the row
/// was never present, and the cap did not move when it stopped being
/// ignored.
///
/// Was 6, measured 2026-09-18 that morning, with 12 `HandleData` (1/3,
/// 4936 B) and 19 `Token` (1/3, 976 B) in the list; task 8 gave both a
/// reader (`MinidumpLoader::handles`, `MinidumpLoader::token`) and an
/// oracle (`minidump_streams_host_oracle.rs`), and the cap came down in the
/// same commit. Was 8, measured 2026-09-17, with 14 `UnloadedModuleList` and
/// 24 `ThreadNames` in the list; hardening wave 3 task 5 gave both a reader
/// and an oracle, and the cap came down in the same commit.
///
/// The number was written down as 7 before the first run, from the belief
/// that `dbghelp` never writes `FunctionTable`; the run measured it in all
/// three fixtures. That is what the constant is for. Same rule as
/// [`PE_IGNORED_CAP`].
const STREAM_IGNORED_CAP: usize = 0;

// ===========================================================================
// Consistency of the tables, checked on every host
// ===========================================================================

fn rdex_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A file under `rdex/`, read at run time rather than `include_str!`-ed so the
/// check is against the tree as it is and not as it was compiled.
fn rdex_source(relative: &str) -> String {
    let path = rdex_root().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "{} is named by the census and unreadable: {error}",
            path.display()
        )
    })
}

fn tables() -> [(&'static str, &'static [Row]); 2] {
    [
        ("PE data directory", &PE_TABLE),
        ("minidump stream", &STREAM_TABLE),
    ]
}

/// Whether `line` mentions `ty` as a whole word — `impl<'a> MinidumpMemory<'a> {`
/// mentions `MinidumpMemory`, and `impl MinidumpMemoryRegion {` does not.
fn mentions_type(line: &str, ty: &str) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(at) = line[from..].find(ty) {
        let start = from + at;
        let end = start + ty.len();
        let before_ok = !line[..start].chars().next_back().is_some_and(is_ident);
        let after_ok = !line[end..].chars().next().is_some_and(is_ident);
        if before_ok && after_ok {
            return true;
        }
        from = end;
    }
    false
}

/// Whether `text` defines `function` as [`Reader::function`] spells it: a bare
/// `name` is `fn name(` anywhere; `Type::name` is `fn name(` between an
/// `impl … Type …` header at column 0 (its `{` may sit after a `where` clause
/// on a later line) and the `}` at column 0 that closes the block.
fn defines_function(text: &str, function: &str) -> bool {
    let Some((ty, name)) = function.split_once("::") else {
        return text.contains(&format!("fn {function}("));
    };
    let needle = format!("fn {name}(");
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("impl") && mentions_type(line, ty) {
            inside = true;
            continue;
        }
        if line == "}" {
            inside = false;
            continue;
        }
        if inside && line.contains(&needle) {
            return true;
        }
    }
    false
}

/// The list slice must be the list, not the file: a `.dll"` in a comment, a
/// helper call or a second constant is not a compared image.
#[test]
fn only_the_named_list_constant_contributes_images() {
    let text = "// loads \"stray.dll\" for a probe\nconst REFERENCE_MODULES: &[&str] = &[\n    \"C:\\\\Windows\\\\System32\\\\wintrust.dll\",\n    \"C:\\\\Windows\\\\System32\\\\netapi32.dll\",\n];\nconst OTHER: &[&str] = &[\"other.dll\"];\nfn helper() { system_export(\"dbghelp.dll\", c\"X\"); }\n";
    let names = dll_names_in(list_constant(text, "scratch", "REFERENCE_MODULES"));
    assert_eq!(
        names,
        ["wintrust.dll", "netapi32.dll"]
            .map(String::from)
            .into_iter()
            .collect(),
        "only the two images in the named list"
    );
    assert!(
        dll_names_in(text).contains("stray.dll"),
        "the whole file would have counted the comment"
    );
    let missing = std::panic::catch_unwind(|| list_constant(text, "scratch", "MODULES"));
    assert!(
        missing.is_err(),
        "a list that is not there must panic, not read nothing"
    );
}

/// The qualified form must see the impl block, not the file: the same needle
/// against text where the constructor belongs to another type is a miss.
#[test]
fn a_qualified_reader_name_is_found_only_inside_its_own_impl_block() {
    let text = "impl<'a> MinidumpMemory<'a> {\n    pub fn new(dump: &'a MmapMinidump) -> Self {\n    }\n}\n\nstruct Cursor;\n\nimpl Cursor {\n    fn new() -> Self {\n        Cursor\n    }\n}\n";
    assert!(defines_function(text, "MinidumpMemory::new"));
    assert!(defines_function(text, "Cursor::new"));
    assert!(
        defines_function(text, "new"),
        "the bare form is the old any-fn rule"
    );
    assert!(!defines_function(text, "MinidumpMemoryRegion::new"));
    let renamed = text.replacen("pub fn new(", "pub fn open(", 1);
    assert!(
        !defines_function(&renamed, "MinidumpMemory::new"),
        "after the rename only Cursor has a `new`, and the qualified needle must not take it"
    );
    assert!(
        defines_function(&renamed, "new"),
        "the bare needle still matches Cursor::new — which is why the row is qualified"
    );
}

/// Every reader, oracle function and bail text the tables name must exist in
/// the file the row names. This is what turns a row false when an oracle is
/// renamed or deleted — the idea `census.rs::no_exemption_is_dead` has for its
/// exemptions.
#[test]
fn every_name_in_the_tables_is_live() {
    let mut dead = Vec::new();
    let mut checked = 0usize;
    // Every file the tables name, read once.
    let mut cache: BTreeMap<&str, String> = BTreeMap::new();
    for (_, table) in tables() {
        for row in table {
            for file in row
                .readers
                .iter()
                .map(|r| r.file)
                .chain(row.compared_by.iter().map(|o| o.file))
                .chain(row.refusal.iter().map(|r| r.file))
            {
                cache.entry(file).or_insert_with(|| rdex_source(file));
            }
        }
    }
    let text_of = |file: &str| -> &String { &cache[file] };
    for (what, table) in tables() {
        for row in table {
            for r in row.readers {
                checked += 1;
                if !defines_function(text_of(r.file), r.function) {
                    dead.push(format!(
                        "{what} {} {}: reader {}::{} — no such `fn` in that file (a `Type::name` must sit inside an `impl` block naming `Type`)",
                        row.id, row.name, r.file, r.function
                    ));
                }
            }
            for o in row.compared_by {
                checked += 1;
                let needle = format!("fn {}(", o.function);
                if !text_of(o.file).contains(&needle) {
                    dead.push(format!(
                        "{what} {} {}: oracle {}::{} — no `{needle}` in that file",
                        row.id, row.name, o.file, o.function
                    ));
                }
            }
            if let Some(refusal) = &row.refusal {
                checked += 1;
                let text = text_of(refusal.file);
                let function = format!("fn {}(", refusal.function);
                if !text.contains(&function) {
                    dead.push(format!(
                        "{what} {} {}: refusal {}::{} — no `{function}` in that file",
                        row.id, row.name, refusal.file, refusal.function
                    ));
                }
                if !text.contains(refusal.bail_text) {
                    dead.push(format!(
                        "{what} {} {}: the bail text {:?} is not in {}",
                        row.id, row.name, refusal.bail_text, refusal.file
                    ));
                }
            }
        }
    }
    assert!(
        checked >= 20,
        "only {checked} names were checked; the tables have lost most of their evidence"
    );
    assert!(
        dead.is_empty(),
        "{} name(s) the census tables rely on no longer exist, so the rows that name them are claims about nothing. Either the function was renamed — update the row — or it was deleted, and the row's status is no longer true:\n{}",
        dead.len(),
        dead.join("\n")
    );
}

/// A status is not an opinion; it is what the evidence beside it supports.
#[test]
fn every_status_is_the_one_its_evidence_supports() {
    let mut wrong = Vec::new();
    for (what, table) in tables() {
        for row in table {
            let has_reader = !row.readers.is_empty();
            let has_oracle = !row.compared_by.is_empty();
            let has_refusal = row.refusal.is_some();
            let supported = match row.status {
                Status::Compared => has_reader && has_oracle && !has_refusal,
                Status::ReadNotCompared => has_reader && !has_oracle && !has_refusal,
                Status::RefusedByDesign => has_refusal && !has_oracle,
                Status::Ignored => !has_reader && !has_oracle && !has_refusal,
            };
            if !supported {
                wrong.push(format!(
                    "{what} {} {}: says {} with {} reader(s), {} oracle(s), refusal {}",
                    row.id,
                    row.name,
                    row.status.label(),
                    row.readers.len(),
                    row.compared_by.len(),
                    has_refusal
                ));
            }
            if row.status == Status::Ignored && row.note.is_empty() {
                wrong.push(format!(
                    "{what} {} {}: an ignored row must say what is being ignored",
                    row.id, row.name
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "rows whose status their own columns do not support:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn the_pe_table_is_the_sixteen_directories_in_index_order() {
    for (index, row) in PE_TABLE.iter().enumerate() {
        assert_eq!(
            row.id as usize, index,
            "PE_TABLE row {index} is {} {}",
            row.id, row.name
        );
    }
}

#[test]
fn the_stream_table_is_ascending_and_covers_three_through_twenty_four() {
    let ids: Vec<u32> = STREAM_TABLE.iter().map(|row| row.id).collect();
    assert_eq!(ids, (3..=24).collect::<Vec<u32>>(), "{ids:?}");
}

/// The initialiser of `const <name>` in `text` — from its declaration to the
/// `];` that closes the slice — so a `.dll"` token is counted only when it is
/// in the oracle's list, not in a comment or a helper elsewhere in the file.
/// A missing constant is a panic naming it: a renamed list is a row that
/// checks nothing.
fn list_constant<'t>(text: &'t str, file: &str, name: &str) -> &'t str {
    let head = format!("const {name}:");
    let start = text.find(&head).unwrap_or_else(|| {
        panic!("{file} has no `{head}`; PE_ORACLES names a list that is not there")
    });
    let end = text[start..]
        .find("];")
        .unwrap_or_else(|| panic!("{file}: `{head}` is not closed by `];`"));
    &text[start..start + end]
}

/// Every `<name>.dll"` token in `text`: the way each of the eight PE oracles
/// spells the images it compares, whether as a full `System32` path, a
/// `(path, basename)` pair or a bare basename.
fn dll_names_in(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = text;
    while let Some(at) = rest.find(".dll\"") {
        let head = &rest[..at];
        let start = head
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        if start < at {
            names.insert(format!("{}.dll", &head[start..]));
        }
        rest = &rest[at + 5..];
    }
    names
}

/// The sample is not this file's own list: every image is taken from the
/// oracle it names, so the presence counts are over files a comparison is
/// already made on — and, the other way round, every image one of those
/// oracles compares is in the sample, so the census's denominator cannot
/// quietly fall behind an oracle that grew a module.
#[test]
fn the_pe_sample_is_the_union_of_the_oracles_own_lists() {
    // Forward: every sample image is in the *list* of the oracle it names —
    // the same `list_constant` slice the reverse half reads, not the whole
    // file. Until hardening wave 4 this half scanned the file, so a
    // `"kernel32.dll"` handed to a helper (`pe_symbolizer_host_oracle.rs`
    // builds its fixtures with one) would have vouched for a sample entry the
    // oracle never compares; the reverse half was already list-only and the
    // two halves disagreed about what "names" meant.
    let mut missing = Vec::new();
    for (path, from) in PE_SAMPLE {
        let basename = path.rsplit('\\').next().expect("a path");
        let Some((_, list)) = PE_ORACLES.iter().find(|(file, _)| file == from) else {
            // Reported by the attribution check below, with the better message.
            continue;
        };
        let text = rdex_source(from);
        if !dll_names_in(list_constant(&text, from, list)).contains(basename) {
            missing.push(format!(
                "{path}: `{basename}` is not in {from}'s `{list}` (a mention elsewhere in the file is not a compared image)"
            ));
        }
    }
    let mut names: Vec<&str> = PE_SAMPLE.iter().map(|(path, _)| *path).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(
        names.len(),
        PE_SAMPLE.len(),
        "the sample lists an image twice"
    );
    assert!(
        missing.is_empty(),
        "sample images no oracle names:\n{}",
        missing.join("\n")
    );

    // The other direction: the union of what the oracles name is the
    // sample. The oracle list is PE_ORACLES, fixed, and every entry's `from`
    // must be one of them — a sample that stopped naming an oracle would
    // otherwise stop scanning it.
    for (path, from) in PE_SAMPLE {
        assert!(
            PE_ORACLES.iter().any(|(file, _)| file == from),
            "{path} is attributed to {from}, which is not one of the PE oracles in PE_ORACLES"
        );
    }
    let sampled: BTreeSet<String> = PE_SAMPLE
        .iter()
        .map(|(path, _)| path.rsplit('\\').next().expect("a path").to_string())
        .collect();
    let mut named = BTreeSet::new();
    for (from, list) in PE_ORACLES {
        let text = rdex_source(from);
        for name in dll_names_in(list_constant(&text, from, list)) {
            named.insert(format!("{name} ({from})"));
        }
    }
    let unsampled: Vec<&String> = named
        .iter()
        .filter(|entry| {
            let name = entry.split(' ').next().expect("a name");
            !sampled.contains(name)
        })
        .collect();
    assert!(
        unsampled.is_empty(),
        "images an oracle compares that the sample does not count: {unsampled:?}. Add them to PE_SAMPLE, or the presence counts are over a smaller set than the comparisons"
    );
    assert!(
        named.len() >= PE_SAMPLE.len(),
        "the oracles name {} images and the sample has {}: the oracle files have lost the lists this test reads",
        named.len(),
        PE_SAMPLE.len()
    );
}

/// The classified floors are a property of the tables and need no host.
#[test]
fn the_classified_floors_hold() {
    let pe = PE_TABLE
        .iter()
        .filter(|row| row.status.is_classified())
        .count();
    let streams = STREAM_TABLE
        .iter()
        .filter(|row| row.status.is_classified())
        .count();
    assert!(
        pe >= PE_CLASSIFIED_FLOOR,
        "PE_TABLE classifies {pe} directories as read, compared or refused, below the floor of {PE_CLASSIFIED_FLOOR}: a reader or refusal was removed without the floor moving"
    );
    assert!(
        streams >= STREAM_CLASSIFIED_FLOOR,
        "STREAM_TABLE classifies {streams} streams as read, compared or refused, below the floor of {STREAM_CLASSIFIED_FLOOR}: a reader or refusal was removed without the floor moving"
    );
    let mut text = String::new();
    for (name, floor, measured) in [
        ("PE_CLASSIFIED_FLOOR", PE_CLASSIFIED_FLOOR, pe),
        ("STREAM_CLASSIFIED_FLOOR", STREAM_CLASSIFIED_FLOOR, streams),
    ] {
        if measured > floor {
            text.push_str(&format!("  note: {name} is {floor}, measured {measured}; a floor below its measurement tolerates losing the difference in silence. Raise it onto its number.\n"));
        }
    }
    report(&text);
}

// ===========================================================================
// The census itself: presence over real input, on a Windows x86-64 host
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
mod census {
    /// Nothing reads this. It ties this module's `#[cfg]` to the gate that
    /// claims the census is running: the `const _` at the end of the file
    /// names this path under the gate's own condition, so a host the gate says
    /// can run the census whose counting is nonetheless not compiled is a named
    /// build error rather than a binary that reports `ok` having counted
    /// nothing.
    pub(super) const COMPILED: () = ();

    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use minidump::MmapMinidump;
    use rdex::{PeImage, read_pe_exports_with_notes};

    use super::census_record::{self, Outcome, whole};
    use super::dump_fixture::{
        self, MINIDUMP_NORMAL, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO,
        MINIDUMP_WITH_HANDLE_DATA, MINIDUMP_WITH_THREAD_INFO, MINIDUMP_WITH_TOKEN_INFORMATION,
        MINIDUMP_WITH_UNLOADED_MODULES, write_dump,
    };
    use super::{
        PE_CLASSIFIED_FLOOR, PE_IGNORED_CAP, PE_SAMPLE, PE_TABLE, Row, STREAM_CLASSIFIED_FLOOR,
        STREAM_IGNORED_CAP, STREAM_TABLE, Status, pe_fixture, report,
    };

    // -----------------------------------------------------------------------
    // PE presence
    // -----------------------------------------------------------------------

    /// `IMAGE_DIRECTORY_ENTRY_IMPORT` and `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`:
    /// the two Windows walks by RVA alone, ignoring the size field, and the two
    /// `pe_imports.rs` reads through `data_directory_rva`. Presence for these
    /// is by RVA; for every other index `data_directory` — RVA and size both
    /// non-zero — is the rule, and a directory the size rule hides is reported.
    const PRESENT_BY_RVA_ALONE: [usize; 2] = [1, 13];

    struct PePresence {
        images: usize,
        /// Per index: how many sample images declare the directory.
        present: [usize; 16],
        /// Per index: how many declare an RVA with a zero size — present to
        /// `data_directory_rva` and hidden from `data_directory`.
        rva_only: [usize; 16],
    }

    fn pe_presence() -> PePresence {
        let mut presence = PePresence {
            images: 0,
            present: [0; 16],
            rva_only: [0; 16],
        };
        for (path, _) in PE_SAMPLE {
            let file = match crate::host_files::read(path) {
                Ok(file) => file,
                Err(error) if crate::PE_SAMPLE_OPTIONAL.contains(path) && error.is_absent() => {
                    report(&format!(
                        "structure-census: `{path}` is not on this host ({error}); it is optional (the SDK's Application Verifier) and the presence counts run without it\n"
                    ));
                    continue;
                }
                Err(error) => panic!("this host cannot read {error}"),
            };
            let image = PeImage::load(&file).unwrap_or_else(|error| {
                panic!("`{path}` is a shipped system DLL and this loader refused it: {error:#}")
            });
            presence.images += 1;
            for index in 0..16 {
                let by_rva = image.data_directory_rva(index).is_some();
                let sized = image.data_directory(index).is_some();
                if by_rva && !sized {
                    presence.rva_only[index] += 1;
                }
                let present = if PRESENT_BY_RVA_ALONE.contains(&index) {
                    by_rva
                } else {
                    sized
                };
                if present {
                    presence.present[index] += 1;
                }
            }
        }
        presence
    }

    // -----------------------------------------------------------------------
    // Leniencies: which LoadNote codes real files exercise
    // -----------------------------------------------------------------------

    /// Per `LoadNote` code: the corpus files that carried it, and the
    /// leniency fixtures that did — hardening wave 5, task 8.
    struct Leniencies {
        /// Real files read: the sample plus every file under `RDEX_PE_CORPUS`.
        files: usize,
        /// The files of either that could not be read (task HOSTREAD).
        unread: crate::host_files::HostFiles,
        /// Whether `RDEX_PE_CORPUS` was set.
        corpus: bool,
        real: BTreeMap<&'static str, Vec<String>>,
        fixtures: BTreeMap<&'static str, Vec<String>>,
    }

    /// Every code one load takes: at the preferred base (`PE1003` and the
    /// export notes) and one page-multiple away (the relocation notes).
    fn codes_of(file: &[u8]) -> Vec<&'static str> {
        let mut codes = Vec::new();
        for image in [
            PeImage::load(file).ok(),
            PeImage::load(file)
                .ok()
                .and_then(|image| PeImage::load_at(file, image.preferred_base() + 0x10_0000).ok()),
        ]
        .into_iter()
        .flatten()
        {
            codes.extend(image.load_notes().iter().map(|note| note.code()));
            if let Ok((_, notes)) = read_pe_exports_with_notes(&image) {
                codes.extend(notes.iter().map(|note| note.code()));
            }
        }
        codes.sort_unstable();
        codes.dedup();
        codes
    }

    fn leniencies() -> Leniencies {
        let mut tally = Leniencies {
            files: 0,
            unread: crate::host_files::HostFiles::new(),
            corpus: std::env::var("RDEX_PE_CORPUS").is_ok(),
            real: BTreeMap::new(),
            fixtures: BTreeMap::new(),
        };
        let mut paths: Vec<PathBuf> = PE_SAMPLE
            .iter()
            .map(|(path, _)| PathBuf::from(path))
            .collect();
        if let Ok(value) = std::env::var("RDEX_PE_CORPUS") {
            for directory in value.split(';').filter(|d| !d.trim().is_empty()) {
                let mut here: Vec<PathBuf> = std::fs::read_dir(directory.trim())
                    .unwrap_or_else(|error| {
                        panic!("RDEX_PE_CORPUS names `{directory}`, which cannot be read: {error}")
                    })
                    .flatten()
                    .map(|entry| entry.path())
                    .filter(|path| path.is_file())
                    .collect();
                here.sort();
                paths.extend(here);
            }
        }
        for path in paths {
            let Some(file) = tally.unread.read(&path) else {
                continue;
            };
            if file.len() < 2 || &file[..2] != b"MZ" {
                continue;
            }
            tally.files += 1;
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            for code in codes_of(&file) {
                tally.real.entry(code).or_default().push(name.clone());
            }
        }
        for is_64_bit in [true, false] {
            for fixture in pe_fixture::leniency_fixtures(is_64_bit) {
                let label = format!("{}-{}", fixture.name, if is_64_bit { 64 } else { 32 });
                for code in codes_of(&fixture.file) {
                    tally.fixtures.entry(code).or_default().push(label.clone());
                }
            }
        }
        tally
    }

    /// The codes at least one **real** file must carry when the corpus
    /// that produced this task is at hand: `Engine.dll`'s two.
    const LENIENCY_FLOOR_WITH_CORPUS: &[&str] = &["PE1001", "PE1004"];

    // -----------------------------------------------------------------------
    // Minidump presence: dumps written of this process
    // -----------------------------------------------------------------------

    /// The dumps the stream half counts presence over, as `(label, MINIDUMP_TYPE)`.
    ///
    /// The first two are the exact types `minidump_host_oracle.rs` writes
    /// (`without-memory-info.dmp` and `with-memory-info.dmp`). The third is a
    /// full-memory dump — what `win32_join_oracle.rs` runs code out of — with
    /// the flags a full user-mode dump of a live process commonly carries, so
    /// that the streams such a dump brings are in the population and not only
    /// the ones the crate's own fixtures happen to have.
    pub(super) const DUMP_FIXTURES: &[(&str, u32)] = &[
        ("MiniDumpNormal", MINIDUMP_NORMAL),
        (
            "MiniDumpNormal | MiniDumpWithFullMemoryInfo",
            MINIDUMP_NORMAL | MINIDUMP_WITH_FULL_MEMORY_INFO,
        ),
        (
            "MiniDumpWithFullMemory | HandleData | UnloadedModules | FullMemoryInfo | ThreadInfo | TokenInformation",
            MINIDUMP_WITH_FULL_MEMORY
                | MINIDUMP_WITH_HANDLE_DATA
                | MINIDUMP_WITH_UNLOADED_MODULES
                | MINIDUMP_WITH_FULL_MEMORY_INFO
                | MINIDUMP_WITH_THREAD_INFO
                | MINIDUMP_WITH_TOKEN_INFORMATION,
        ),
    ];

    /// This binary's dumps: `rdex-structure-census-<pid>` under
    /// `CARGO_TARGET_TMPDIR`; `dump_fixture::dump_directory` says why there.
    fn dump_directory() -> PathBuf {
        dump_fixture::dump_directory("rdex-structure-census-")
    }

    struct StreamPresence {
        fixtures: usize,
        /// Per stream type: how many fixtures carry it, with its byte size in
        /// the last fixture that did.
        present: BTreeMap<u32, (usize, u32)>,
        /// `UnusedStream` (0) directory entries seen — padding, not counted.
        unused_entries: usize,
        /// Bytes of each fixture, for the printout.
        sizes: Vec<u64>,
    }

    fn stream_presence() -> StreamPresence {
        let dir = dump_directory();
        let mut presence = StreamPresence {
            fixtures: 0,
            present: BTreeMap::new(),
            unused_entries: 0,
            sizes: Vec::new(),
        };
        for (index, (label, dump_type)) in DUMP_FIXTURES.iter().enumerate() {
            let path = dir.join(format!("fixture-{index}.dmp"));
            write_dump(&path, *dump_type, Vec::new());
            presence
                .sizes
                .push(std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0));
            {
                let dump = MmapMinidump::read_path(&path).unwrap_or_else(|error| {
                    panic!("the dump just written at {path:?} ({label}) does not parse: {error}")
                });
                let mut streams = 0usize;
                for directory in dump.all_streams() {
                    if directory.stream_type == 0 {
                        presence.unused_entries += 1;
                        continue;
                    }
                    streams += 1;
                    let entry = presence
                        .present
                        .entry(directory.stream_type)
                        .or_insert((0, 0));
                    entry.0 += 1;
                    entry.1 = directory.location.data_size;
                }
                assert!(
                    streams >= 4,
                    "{label}: the dump carries {streams} stream(s); a MiniDumpNormal dump has at least a thread list, a module list, a memory list and system info, so the writer produced something this census cannot count"
                );
            }
            presence.fixtures += 1;
            let _ = std::fs::remove_file(&path);
        }
        let _ = std::fs::remove_dir_all(&dir);
        presence
    }

    // -----------------------------------------------------------------------
    // The printout and the ratchets
    // -----------------------------------------------------------------------

    fn readers_of(row: &Row) -> String {
        if row.readers.is_empty() {
            return "(none)".to_string();
        }
        row.readers
            .iter()
            .map(|r| format!("{}::{}", r.file.trim_start_matches("src/"), r.function))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn compared_of(row: &Row) -> String {
        if let Some(refusal) = &row.refusal {
            return format!(
                "bail!(\"{}…\") in {}::{}",
                refusal.bail_text,
                refusal.file.trim_start_matches("src/"),
                refusal.function
            );
        }
        if row.compared_by.is_empty() {
            return "(none)".to_string();
        }
        row.compared_by
            .iter()
            .map(|o| format!("{}::{}", o.file.trim_start_matches("tests/"), o.function))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// One table, and the two numbers it yields: rows classified, and rows
    /// present-and-ignored (with their ids, the finding).
    fn print_table(
        text: &mut String,
        table: &[Row],
        id_header: &str,
        present_of: impl Fn(u32) -> Option<String>,
    ) -> (usize, Vec<String>) {
        text.push_str(&format!(
            "  {:<6} {:<26} {:<10} {:<18} readers / refusal  →  compared-by\n",
            id_header, "name", "present", "status"
        ));
        let mut classified = 0usize;
        let mut ignored_present = Vec::new();
        let mut ignored_absent = Vec::new();
        for row in table {
            let present = present_of(row.id);
            let present_text = present.clone().unwrap_or_else(|| "0".to_string());
            text.push_str(&format!(
                "  {:<6} {:<26} {:<10} {:<18} {}  →  {}\n",
                row.id,
                row.name,
                present_text,
                row.status.label(),
                readers_of(row),
                compared_of(row)
            ));
            if !row.note.is_empty() {
                text.push_str(&format!("         note: {}\n", row.note));
            }
            if row.status.is_classified() {
                classified += 1;
            } else if present.is_some() {
                ignored_present.push(format!("{} {} ({})", row.id, row.name, present_text));
            } else {
                ignored_absent.push(format!("{} {}", row.id, row.name));
            }
        }
        let by_status = |status: Status| table.iter().filter(|row| row.status == status).count();
        text.push_str(&format!(
            "  classified (read, compared or refused by name): {classified} of {} — compared {}, read-not-compared {}, refused-by-design {}\n",
            table.len(),
            by_status(Status::Compared),
            by_status(Status::ReadNotCompared),
            by_status(Status::RefusedByDesign)
        ));
        text.push_str(&format!(
            "  ignored, present in at least one sample — THE FINDING: {}{}\n",
            ignored_present.len(),
            if ignored_present.is_empty() {
                String::new()
            } else {
                format!(": {}", ignored_present.join(", "))
            }
        ));
        text.push_str(&format!(
            "  ignored, present in none of the samples: {}{}\n",
            ignored_absent.len(),
            if ignored_absent.is_empty() {
                String::new()
            } else {
                format!(": {}", ignored_absent.join(", "))
            }
        ));
        (classified, ignored_present)
    }

    fn slack_note(text: &mut String, name: &str, value: usize, measured: usize, is_cap: bool) {
        let slack = if is_cap {
            value > measured
        } else {
            measured > value
        };
        if slack {
            text.push_str(&format!(
                "  note: {name} is {value}, measured {measured}; a {} tolerates {} in silence. Set it to its measurement, in the commit that moved it.\n",
                if is_cap { "cap above its measurement" } else { "floor below its measurement" },
                if is_cap { "a new ignored structure" } else { "losing the difference" }
            ));
        }
    }

    /// **The census.** Presence over real input, every row printed, the four
    /// ratchets checked, and the ignored rows named as the finding.
    #[test]
    fn every_structure_present_in_real_input_is_read_compared_refused_or_ignored_by_name() {
        if !super::host_can_run_the_census() {
            return;
        }

        let mut text = String::new();

        // --- PE ---
        let pe = pe_presence();
        assert_eq!(pe.images, PE_SAMPLE.len(), "every sample image must load");
        text.push_str(&format!(
            "structure-census: PE data directories, over {} sample images (the union of the pe_image, pe_process, pe_symbolizer, pe_exception, unwind, pe_certificates, pe_resources, virtual_unwind, loader_parity and pe_seeds host oracles' module lists):
",
            pe.images
        ));
        let (pe_classified, pe_ignored) = print_table(&mut text, &PE_TABLE, "index", |id| {
            let count = pe.present[id as usize];
            (count > 0).then(|| format!("{count}/{}", pe.images))
        });
        let hidden: Vec<String> = (0..16)
            .filter(|&index| pe.rva_only[index] > 0)
            .map(|index| {
                format!(
                    "{index} {} ({} image(s))",
                    PE_TABLE[index].name, pe.rva_only[index]
                )
            })
            .collect();
        text.push_str(&format!(
            "  presence rule: indices {:?} by RVA alone (data_directory_rva, as pe_imports.rs reads them); every other index needs RVA and size (data_directory). Declared with an RVA and a zero size: {}\n",
            PRESENT_BY_RVA_ALONE,
            if hidden.is_empty() { "none".to_string() } else { hidden.join(", ") }
        ));
        text.push_str(&format!(
            "  ratchets: PE_CLASSIFIED_FLOOR {PE_CLASSIFIED_FLOOR} (measured {pe_classified}), PE_IGNORED_CAP {PE_IGNORED_CAP} (measured {})\n",
            pe_ignored.len()
        ));
        slack_note(
            &mut text,
            "PE_CLASSIFIED_FLOOR",
            PE_CLASSIFIED_FLOOR,
            pe_classified,
            false,
        );
        slack_note(
            &mut text,
            "PE_IGNORED_CAP",
            PE_IGNORED_CAP,
            pe_ignored.len(),
            true,
        );

        // --- minidump ---
        let streams = stream_presence();
        assert_eq!(
            streams.fixtures,
            DUMP_FIXTURES.len(),
            "every fixture dump must be written and parsed"
        );
        text.push_str(&format!(
            "structure-census: minidump streams, over {} fixture dumps of this process written by MiniDumpWriteDump:\n",
            streams.fixtures
        ));
        for (index, ((label, dump_type), size)) in
            DUMP_FIXTURES.iter().zip(&streams.sizes).enumerate()
        {
            text.push_str(&format!(
                "  fixture {index}: {label} (MINIDUMP_TYPE {dump_type:#x}), {size} bytes\n"
            ));
        }
        let (stream_classified, mut stream_ignored) =
            print_table(&mut text, &STREAM_TABLE, "type", |id| {
                streams
                    .present
                    .get(&id)
                    .map(|(count, size)| format!("{count}/{} ({size} B)", streams.fixtures))
            });
        // A stream the table does not name is ignored by definition.
        let unlisted: Vec<String> = streams
            .present
            .keys()
            .filter(|id| !STREAM_TABLE.iter().any(|row| row.id == **id))
            .map(|id| {
                let (count, size) = streams.present[id];
                format!("{id:#x} ({count}/{} fixtures, {size} B)", streams.fixtures)
            })
            .collect();
        text.push_str(&format!(
            "  stream types present that the table does not name (counted as ignored): {}\n",
            if unlisted.is_empty() {
                "none".to_string()
            } else {
                unlisted.join(", ")
            }
        ));
        stream_ignored.extend(unlisted);
        text.push_str(&format!(
            "  UnusedStream (0) directory entries seen: {} — dbghelp's padding, not a structure, not counted\n",
            streams.unused_entries
        ));
        text.push_str(&format!(
            "  ratchets: STREAM_CLASSIFIED_FLOOR {STREAM_CLASSIFIED_FLOOR} (measured {stream_classified}), STREAM_IGNORED_CAP {STREAM_IGNORED_CAP} (measured {})\n",
            stream_ignored.len()
        ));
        slack_note(
            &mut text,
            "STREAM_CLASSIFIED_FLOOR",
            STREAM_CLASSIFIED_FLOOR,
            stream_classified,
            false,
        );
        slack_note(
            &mut text,
            "STREAM_IGNORED_CAP",
            STREAM_IGNORED_CAP,
            stream_ignored.len(),
            true,
        );

        // --- leniencies ---
        let lenient = leniencies();
        text.push_str(&format!(
            "[leniencies] LoadNote codes over {} real file(s) ({}; {}) and {} fixture measurements:\n",
            lenient.files,
            lenient.unread.summary(),
            if lenient.corpus {
                "the sample and RDEX_PE_CORPUS"
            } else {
                "the sample; RDEX_PE_CORPUS unset"
            },
            lenient.fixtures.values().map(Vec::len).sum::<usize>()
        ));
        for code in rdex::LoadNote::CODES {
            let real = lenient.real.get(code).map(Vec::len).unwrap_or(0);
            let fixtures = lenient.fixtures.get(code).map(Vec::len).unwrap_or(0);
            let who = match (real, fixtures) {
                (0, 0) => "no file and no fixture exercises it".to_string(),
                (0, _) => format!(
                    "no real file exercises it; fixtures: {}",
                    lenient.fixtures[code].join(", ")
                ),
                (_, _) => format!(
                    "real: {}{}",
                    lenient.real[code]
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                    if real > 6 {
                        format!(", … ({real})")
                    } else {
                        String::new()
                    }
                ),
            };
            text.push_str(&format!(
                "  {code}: {real} real file(s), {fixtures} fixture(s) — {who}\n"
            ));
        }
        text.push_str(&format!(
            "  floor: {:?} in at least one real file when RDEX_PE_CORPUS is set (Engine.dll's directory), else in at least one fixture; PE1002 is reserved and never emitted (measured: the loader refuses a zero SizeOfBlock)\n",
            LENIENCY_FLOOR_WITH_CORPUS
        ));

        report(&text);

        for code in LENIENCY_FLOOR_WITH_CORPUS {
            if lenient.corpus {
                assert!(
                    lenient
                        .real
                        .get(code)
                        .is_some_and(|files| !files.is_empty()),
                    "{code}: RDEX_PE_CORPUS is set and no real file under it or the sample carried it; the corpus that produced this leniency has stopped exercising it; {}",
                    lenient.unread.report()
                );
            } else {
                assert!(
                    lenient
                        .fixtures
                        .get(code)
                        .is_some_and(|files| !files.is_empty()),
                    "{code}: no leniency fixture carries it"
                );
            }
        }
        for code in rdex::LoadNote::CODES {
            if *code == "PE1002" {
                assert!(
                    !lenient.real.contains_key(code) && !lenient.fixtures.contains_key(code),
                    "PE1002 is reserved and was emitted"
                );
                continue;
            }
            assert!(
                lenient
                    .fixtures
                    .get(code)
                    .is_some_and(|files| !files.is_empty()),
                "{code}: no leniency fixture carries it, so nothing pins the loader's rule for it"
            );
        }

        // The four ratchets. Floors first, caps second; the message names the
        // rows so the reader does not have to find the table.
        assert!(
            pe_classified >= PE_CLASSIFIED_FLOOR,
            "PE directories classified as read, compared or refused: {pe_classified}, below PE_CLASSIFIED_FLOOR {PE_CLASSIFIED_FLOOR}"
        );
        // A cap is a ratchet that is meant to reach zero and stay a named
        // constant, so that raising it again is a one-number edit beside a
        // reason. `len() <= 0` is a comparison clippy calls absurd once the
        // cap is 0 (it is, since wave 4 task 6), so the excess over the cap is
        // what is asserted on — the same predicate, written as a count.
        assert!(
            pe_ignored.len().saturating_sub(PE_IGNORED_CAP) == 0,
            "PE directories present in a real image that no code path reads or refuses: {} (cap {PE_IGNORED_CAP}): {}. A directory that has just started appearing in the sample, or a reader that was removed. Either add the reader or the refusal, or — if the directory is genuinely out of scope — say so in its row's note and raise the cap in the same commit with the reason beside the number.",
            pe_ignored.len(),
            pe_ignored.join(", ")
        );
        assert!(
            stream_classified >= STREAM_CLASSIFIED_FLOOR,
            "minidump streams classified as read, compared or refused: {stream_classified}, below STREAM_CLASSIFIED_FLOOR {STREAM_CLASSIFIED_FLOOR}"
        );
        assert!(
            stream_ignored.len().saturating_sub(STREAM_IGNORED_CAP) == 0,
            "minidump streams present in a fixture dump that no code path reads or refuses: {} (cap {STREAM_IGNORED_CAP}): {}. Either add the reader, or say in the row's note why the stream is out of scope and raise the cap in the same commit with the reason beside the number.",
            stream_ignored.len(),
            stream_ignored.join(", ")
        );

        // The record, last: the README's structures row quotes these six —
        // classified and present-and-ignored on each side, over the size of
        // each table — and `xtask` holds the row to the record. Below the
        // four ratchets so a ratchet that moved is reported as itself.
        record_figures(&[
            ("pe_classified", whole(pe_classified)),
            ("pe_ignored", whole(pe_ignored.len())),
            ("pe_directories", whole(PE_TABLE.len())),
            ("stream_classified", whole(stream_classified)),
            ("stream_ignored", whole(stream_ignored.len())),
            ("stream_types", whole(STREAM_TABLE.len())),
        ]);
    }

    /// The command that re-takes this file's section of the census record.
    const BLESS_COMMAND: &str = "RDEX_CENSUS_BLESS=1 RDEX_REQUIRE_STRUCTURE_CENSUS=1 cargo test -p rdex --test structure_census";

    /// This file's section of `remu64/tests/census.recorded`, blessed from
    /// `figures` under `RDEX_CENSUS_BLESS=1` and otherwise checked against
    /// them. The variable is the crate's — `api_census.rs` reads the same one
    /// for its own section — and each test rewrites only its own section, so
    /// blessing here leaves `[api-census]` byte for byte.
    ///
    /// Only reached on a host that ran the census (the gate above returns
    /// first elsewhere), so unlike the differential census there is no host
    /// condition to add: a Windows x86-64 host measures the whole table.
    fn record_figures(figures: &[(&str, String)]) {
        let path = census_record::record_path(env!("CARGO_MANIFEST_DIR"));
        let bless = std::env::var_os(census_record::RDEX_BLESS).is_some();
        match census_record::bless_or_check(
            &path,
            census_record::STRUCTURE_SECTION,
            bless,
            BLESS_COMMAND,
            figures,
        ) {
            Ok(Outcome::Blessed { keys }) => report(&format!(
                "  blessed {keys} key(s) of [{}] into {}\n",
                census_record::STRUCTURE_SECTION,
                path.display()
            )),
            Ok(Outcome::Checked { keys }) => report(&format!(
                "  {keys} key(s) of [{}] agree with {}\n",
                census_record::STRUCTURE_SECTION,
                census_record::RECORD_RELATIVE
            )),
            Err(error) => panic!("{error}"),
        }
    }
}

// The counting this file's gate claims is running must actually be compiled.
// The condition below is the gate's own, so the two cannot drift: if the
// module's `#[cfg]` stops matching it, the path named here does not resolve
// and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[census::COMPILED];
