//! The `clr_metadata` target's input and its in-loop oracle (task FUZZ).
//!
//! # The input
//!
//! One ECMA-335 **metadata root** (`BSJB` …): the bytes the CLI header's
//! `MetaData` directory names. [`wrap`] places it in the smallest PE32 that
//! carries it — one `.text` section at RVA `0x1000` holding a 72-byte CLI
//! header and the root right after it — so that both readers take the same
//! file: rdex through `read_managed_image` and its siblings, and
//! `System.Reflection.Metadata` through `PEReader` in the batch replay
//! (`tests/clr_metadata_host_oracle.rs`, the fuzz-corpus leg). A method's
//! RVA that lands inside the section reads the root's own bytes as its IL
//! body, so the body reader is fuzzed too.
//!
//! # The oracle ([`check`])
//!
//! Every reader and decoder a consumer runs over one image — the tables,
//! the `TypeSpec` rows, the interop tables and every keyed lookup on them,
//! every signature, every constant and every custom-attribute value (types
//! resolved by the image's own [`LocalTypes`]) — under the counting
//! allocator, and then:
//!
//! * no panic (the harness's caller turns one into a crash; overflow checks
//!   are on in the fuzz build);
//! * every refusal names a code the diagnostics registry knows;
//! * the peak heap is at most [`peak_bound`];
//! * the work — bytes allocated in all, which is what these readers do per
//!   byte they copy or decode — is at most [`work_bound`];
//! * this thread's CPU time is at most [`WORK`], linear in the root and the
//!   heap bytes copied: the net under work that allocates nothing (fix
//!   round 1, review M5).
//!
//! Both bounds are linear in the root's length and in the heap bytes the
//! reads copied (which `MAX_CLR_HEAP_BYTES_COPIED` caps per read); their
//! derivation is at each function.

use std::collections::BTreeMap;

use rdex::clr_metadata::attributes::{AttributeContext, LocalTypes};
use rdex::clr_metadata::interop::{self, ClrReadLimits, InteropTables};
use rdex::clr_metadata::{
    ManagedImage, ManagedTypeSpec, heap_bytes_copied_on_this_thread, read_managed_image,
    read_type_specs, sig,
};
use rdex::limits::MAX_CLR_ATTR_BLOB_BYTES;

use super::alloc::{Usage, measure};
use super::pe_fixture::{Fixture, Section};

/// Where the CLI header goes; the root follows it.
pub const CLI_HEADER_RVA: u32 = 0x1000;
/// `IMAGE_COR20_HEADER`'s size.
pub const CLI_HEADER_SIZE: u32 = 72;
/// `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`.
const DIRECTORY_COM_DESCRIPTOR: usize = 14;

/// The smallest PE32 whose CLI header names `root` as its metadata.
pub fn wrap(root: &[u8]) -> Vec<u8> {
    let root_rva = CLI_HEADER_RVA + CLI_HEADER_SIZE;
    let mut text = vec![0u8; CLI_HEADER_SIZE as usize];
    text[0..4].copy_from_slice(&CLI_HEADER_SIZE.to_le_bytes());
    text[4..6].copy_from_slice(&2u16.to_le_bytes());
    text[6..8].copy_from_slice(&5u16.to_le_bytes());
    text[8..12].copy_from_slice(&root_rva.to_le_bytes());
    text[12..16].copy_from_slice(&(root.len() as u32).to_le_bytes());
    // COMIMAGE_FLAGS_ILONLY; no entry point.
    text[16..20].copy_from_slice(&1u32.to_le_bytes());
    text.extend_from_slice(root);
    let size_of_image = (CLI_HEADER_RVA + text.len() as u32)
        .next_multiple_of(0x1000)
        .max(0x2000);
    Fixture::x86()
        .size_of_image(size_of_image)
        .section(Section::text(text))
        .directory(DIRECTORY_COM_DESCRIPTOR, CLI_HEADER_RVA, CLI_HEADER_SIZE)
        .build()
}

/// The metadata root inside a PE whose CLI header names one: the input the
/// target takes, cut from a compiled assembly for a seed.
pub fn root_of(file: &[u8]) -> Option<Vec<u8>> {
    use object::read::pe::ImageNtHeaders;
    fn cut<H: ImageNtHeaders>(file: &[u8]) -> Option<Vec<u8>> {
        let pe = object::read::pe::PeFile::<H>::parse(file).ok()?;
        let dir = pe.data_directories().get(DIRECTORY_COM_DESCRIPTOR)?;
        let header = pe
            .section_table()
            .pe_data_at(file, dir.virtual_address.get(object::LittleEndian))?;
        let rva = u32::from_le_bytes(header.get(8..12)?.try_into().ok()?);
        let size = u32::from_le_bytes(header.get(12..16)?.try_into().ok()?);
        let data = pe.section_table().pe_data_at(file, rva)?;
        Some(data.get(..size as usize)?.to_vec())
    }
    match object::read::pe::optional_header_magic(file).ok()? {
        object::pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => cut::<object::pe::ImageNtHeaders64>(file),
        _ => cut::<object::pe::ImageNtHeaders32>(file),
    }
}

/// What rdex answered for one image: the rows and values it gave, the heap
/// bytes its results hold, and the refusals by code.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reading {
    /// No CLI header: not managed.
    pub native: bool,
    /// Rows answered: every row of every table read, every interop row.
    pub rows: u64,
    /// Values decoded: signatures, constants, attribute values, IL bodies.
    pub values: u64,
    /// The names and blobs the three reads copied into their results.
    pub copied: u64,
    /// Whole reads refused (the image, the `TypeSpec` rows, the interop
    /// tables).
    pub reads_refused: u64,
    /// The heap bytes the refused reads copied before they refused, as
    /// `rdex::clr_metadata::heap_bytes_copied_on_this_thread` counted them:
    /// what those reads held that no result shows.
    pub refused_copied: u64,
    /// Refusals, by code, with how many.
    pub refusals: BTreeMap<&'static str, u64>,
}

impl Reading {
    fn refuse(&mut self, code: &'static str) {
        *self.refusals.entry(code).or_default() += 1;
    }

    fn note(&mut self, refusal: Option<&'static str>) {
        match refusal {
            None => self.values += 1,
            Some(code) => self.refuse(code),
        }
    }
}

/// The names and blobs one image read copied.
fn copied_by_image(image: &ManagedImage) -> u64 {
    let mut n = image.module.name.len() + image.version.len();
    n += image.streams.iter().map(|s| s.name.len()).sum::<usize>();
    for r in &image.type_refs {
        n += r.namespace.len() + r.name.len();
    }
    for ty in &image.types {
        n += ty.namespace.len() + ty.name.len() + ty.full_name.len();
        n += ty
            .generic_params
            .iter()
            .map(|g| g.name.len())
            .sum::<usize>();
        for f in &ty.fields {
            n += f.name.len() + f.signature.len();
        }
        for m in &ty.methods {
            n += m.name.len() + m.signature.len();
            n += m.params.iter().map(|p| p.name.len()).sum::<usize>();
            n += m.generic_params.iter().map(|g| g.name.len()).sum::<usize>();
        }
    }
    for r in &image.member_refs {
        n += r.name.len() + r.signature.len();
    }
    n += image
        .custom_attributes
        .iter()
        .map(|a| a.value.len())
        .sum::<usize>();
    if let Some(a) = &image.assembly {
        n += a.name.len() + a.culture.len() + a.public_key.len();
    }
    for r in &image.assembly_refs {
        n += r.name.len() + r.culture.len() + r.public_key_or_token.len() + r.hash_value.len();
    }
    n as u64
}

fn copied_by_interop(tables: &InteropTables) -> u64 {
    (tables
        .module_refs
        .iter()
        .map(|m| m.name.len())
        .sum::<usize>()
        + tables
            .impl_maps
            .iter()
            .map(|m| m.import_name.len())
            .sum::<usize>()
        + tables
            .constants
            .iter()
            .map(|c| c.value.len())
            .sum::<usize>()) as u64
}

/// Every reader and decoder over `file` (a PE, [`wrap`]'s or any other).
pub fn read_all(file: &[u8]) -> Reading {
    let mut reading = Reading::default();
    let before = heap_bytes_copied_on_this_thread();
    let image = match read_managed_image(file) {
        Ok(Some(image)) => image,
        Ok(None) => {
            reading.native = true;
            return reading;
        }
        Err(error) => {
            reading.reads_refused += 1;
            reading.refused_copied += heap_bytes_copied_on_this_thread() - before;
            reading.refuse(error.code());
            return reading;
        }
    };
    reading.copied += copied_by_image(&image);
    reading.rows += (image.type_refs.len()
        + image.member_refs.len()
        + image.custom_attributes.len()
        + image.assembly_refs.len()
        + usize::from(image.assembly.is_some())) as u64;
    for ty in &image.types {
        reading.rows += 1 + (ty.fields.len() + ty.methods.len() + ty.generic_params.len()) as u64;
        for m in &ty.methods {
            reading.rows += (m.params.len() + m.generic_params.len()) as u64;
            match &m.il_body {
                Some(Ok(_)) => reading.values += 1,
                // A body is refused alone, and the image names the count as
                // `PE0105` in its own diagnostics.
                Some(Err(_)) => reading.refuse("PE0105"),
                None => {}
            }
        }
    }
    let before = heap_bytes_copied_on_this_thread();
    let specs: Vec<ManagedTypeSpec> = match read_type_specs(file) {
        Ok(Some(specs)) => specs,
        Ok(None) => Vec::new(),
        Err(error) => {
            reading.reads_refused += 1;
            reading.refused_copied += heap_bytes_copied_on_this_thread() - before;
            reading.refuse(error.code());
            Vec::new()
        }
    };
    reading.copied += specs.iter().map(|s| s.signature.len() as u64).sum::<u64>();
    reading.rows += specs.len() as u64;
    for ty in &image.types {
        for f in &ty.fields {
            reading.note(
                sig::decode_field_signature(&f.signature)
                    .err()
                    .map(|e| e.code()),
            );
        }
        for m in &ty.methods {
            reading.note(
                sig::decode_method_signature(&m.signature)
                    .err()
                    .map(|e| e.code()),
            );
        }
    }
    for r in &image.member_refs {
        reading.note(
            sig::decode_member_ref_signature(&r.signature)
                .err()
                .map(|e| e.code()),
        );
    }
    for s in &specs {
        reading.note(
            sig::decode_type_spec_signature(&s.signature)
                .err()
                .map(|e| e.code()),
        );
    }
    let before = heap_bytes_copied_on_this_thread();
    match interop::read_interop(file, &ClrReadLimits::new()) {
        Ok(Some(tables)) => {
            reading.copied += copied_by_interop(&tables);
            reading.rows += (tables.module_refs.len()
                + tables.impl_maps.len()
                + tables.class_layouts.len()
                + tables.field_layouts.len()
                + tables.constants.len()) as u64;
            // Every keyed lookup a consumer makes, so the index behind them
            // is exercised on every row.
            for ty in &image.types {
                let _ = tables.layout_of(ty.token);
                for f in &ty.fields {
                    let _ = tables.offset_of(f.token);
                    let _ = tables.constant_of(f.token);
                }
                for m in &ty.methods {
                    if let interop::InteropEntry::Row(row) = tables.import_of(m.token) {
                        let _ = tables.module_ref(row.module);
                    }
                    for p in &m.params {
                        let _ = tables.constant_of(p.token);
                    }
                }
            }
            for c in &tables.constants {
                reading.note(c.decode().err().map(|e| e.code()));
            }
        }
        Ok(None) => {}
        Err(error) => {
            reading.reads_refused += 1;
            reading.refused_copied += heap_bytes_copied_on_this_thread() - before;
            reading.refuse(error.code());
        }
    }
    let context = AttributeContext::new(&image, &specs);
    let mut types = LocalTypes::new(&image);
    for a in &image.custom_attributes {
        reading.note(context.decode(a, &mut types).err().map(|e| e.code()));
    }
    reading
}

/// The heap one image may hold at its peak: `len` bytes of root, `copied`
/// bytes of names and blobs in the results, `refused_copied` bytes the
/// refused reads copied before they refused.
///
/// * **Rows.** Every row is at least two bytes of the table stream
///   (`open_root` holds the declared rows to the bytes present), so a root
///   of `len` bytes has at most `len / 2` rows, and each row's result is
///   under 256 bytes (`MAX_CLR_TOTAL_ROWS`'s doc: 243 for a `TypeDef`, the
///   dearest, measured). The image and the interop tables are held at once,
///   each with a sorted index entry per row, and every vector may carry its
///   growth slack: 512 bytes per root byte. A read that refused held at
///   most the rows it had read, which this term covers too.
/// * **Copies.** The names and blobs held, twice for growth slack, whether
///   a result holds them or a refused read held them before it refused —
///   counted, not assumed at `MAX_CLR_HEAP_BYTES_COPIED` (task FUZZ fix
///   round 1, review I2: 64 MiB per refused read let a 48 MiB reservation
///   before a refusal pass).
/// * **One decode in flight.** A signature (4.1 MiB at its 64 KiB ceiling)
///   or an attribute value (3.1 MiB at its ceiling): 72 bytes per ceiling
///   byte covers either.
pub fn peak_bound(len: usize, copied: u64, refused_copied: u64) -> u64 {
    512 * len as u64 + 2 * copied + 2 * refused_copied + 72 * MAX_CLR_ATTR_BLOB_BYTES as u64
}

/// The bytes one image may allocate in all.
///
/// What these readers do per byte they read is copy it or decode it into a
/// node, so allocation is the measure of their work; a walk that did not
/// allocate would not show here, and the thread-time bound in [`check`]
/// is the net under that.
///
/// * The reads: their peak ([`peak_bound`]), and as much again for the
///   growth of every vector to it.
/// * The decodes: a decode allocates at most 72 bytes per blob byte it
///   reads (the dearest shapes, measured in `clr_metadata_memory.rs`: 67
///   for a signature, 48 for a value), and every blob a decode reads is one
///   a read copied — so 72 × `copied`. **Not** in it: the constructor
///   signature an attribute value is decoded against, which is the
///   constructor's copy and not the attribute row's, and which one
///   constructor may lend to every `CustomAttribute` row. That term is rows
///   × signature bytes, quadratic in the input.
pub fn work_bound(len: usize, copied: u64, refused_copied: u64) -> u64 {
    2 * peak_bound(len, copied, refused_copied) + 72 * copied
}

/// What [`check`] measured.
#[derive(Debug, Clone)]
pub struct Checked {
    pub reading: Reading,
    pub usage: Usage,
    pub cpu: std::time::Duration,
}

/// Run every reader over [`wrap`]`(root)` and hold the result to the
/// oracle; `Err` names what broke.
pub fn check(root: &[u8]) -> Result<Checked, String> {
    super::alloc::assert_installed("clr_metadata");
    let file = wrap(root);
    let ((reading, usage), cpu) = super::work::timed(|| measure(|| read_all(&file)));
    let unknown: Vec<&str> = reading
        .refusals
        .keys()
        .copied()
        .filter(|code| rdex::diagnostics::known_code(code).is_none())
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "refusal codes the diagnostics registry does not know: {unknown:?}"
        ));
    }
    let len = root.len();
    let (copied, refused_copied) = (reading.copied, reading.refused_copied);
    let peak = peak_bound(len, copied, refused_copied);
    if usage.peak as u64 > peak {
        return Err(format!(
            "a {len}-byte root held {} bytes at its peak, above the bound of {peak} (512 per root byte, twice the {copied} bytes copied and the {refused_copied} bytes refused reads copied, one decode at its ceiling): {reading:?}",
            usage.peak
        ));
    }
    let work = work_bound(len, copied, refused_copied);
    if usage.total as u64 > work {
        return Err(format!(
            "a {len}-byte root allocated {} bytes in {} allocations, above the work bound of {work} (twice the peak bound, and 72 per byte of the {copied} copied): {reading:?}",
            usage.total, usage.calls
        ));
    }
    let units = len as u64 + copied + refused_copied;
    super::work::hold(
        "clr_metadata",
        "root bytes and heap bytes copied",
        cpu,
        units,
        WORK,
    )?;
    Ok(Checked {
        reading,
        usage,
        cpu,
    })
}

/// The CPU [`check`] allows per root byte and per heap byte copied, and per
/// root: measured in the replay's debug build over the committed seeds and
/// regressions and 600 corpus inputs (task FUZZ fix round 1), the most per
/// unit was 540 ns on a root of any size (2.2 us on a 9-byte one, which the
/// base covers) and the most any root under 2,000 units took 430 us; this is
/// about ten times each.
pub const WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_micros(5),
    base: std::time::Duration::from_millis(5),
};
