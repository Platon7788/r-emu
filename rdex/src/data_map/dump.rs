//! The dump door (task K3g): what a dump says of a module the static map
//! describes — each item's value and current bytes, the census join that
//! makes a global's class `Observed`, and a DLL's module-local onexit table.
//!
//! # Values
//!
//! The static map is built from the module as the process had it: its
//! captured pages, with the module's file (where this machine has it,
//! mapped at the module's base, relocations applied) filling only the pages
//! the dump did not capture (`of_module`, task K3h-g; until then it was
//! built from the file whenever there was one). Every item, at every level, is read from the
//! dump in 4 KiB pieces and compared with the file:
//!
//! * every byte captured: [`ValueOrigin::DumpEqualsFile`] or
//!   [`ValueOrigin::DumpDiffers`] (a zero-fill byte the dump holds as zero
//!   equals the file's, which is zero);
//! * a byte not captured where the file stands in (a section the process
//!   cannot write: the file's bytes are its bytes): the item's static
//!   value, [`ValueOrigin::File`] or [`ValueOrigin::ZeroFill`], when no byte
//!   was captured; else as if captured;
//! * a byte not captured with no stand-in (a writable section, or no file):
//!   [`ValueOrigin::NotCaptured`], and no current value. Each such section
//!   gets one `PE0261` naming the bytes missing.
//!
//! Without a file, or with one set aside because its section table is not
//! the captured one (`PE0262`), a captured item's value is
//! [`ValueOrigin::Memory`]: nothing to compare it with. Each piece is charged to [`MAX_DATA_DUMP_COMPARE_BYTES`] before it
//! is read; past it the items left keep [`ValueOrigin::Memory`], a `PE0259`
//! names the bytes compared, and the map is partial.
//!
//! # The census join (design D3's S2)
//!
//! A class global (or each element of a class array) is looked up in the
//! census by its start: every object there in a module's data
//! ([`ObjectLocation::Global`]) is charged to
//! [`MAX_DATA_CENSUS_JOIN_OBJECTS`] before it is compared. The census
//! names a class by its vftable; the map names that vftable's class (its
//! RTTI key, else its name), and where it names none the static claim's own
//! final vptr stores are compared with the vftable. Every object agreeing,
//! and at least one at each start: [`Tier::Observed`], with an
//! `init.census-global` step per object. Any object naming another class:
//! the item becomes an unknown item holding both claims as contested, with
//! a `PE0252` — a destroyed global, a stale base vptr and a reassignment
//! are legitimate causes, so neither class is picked.
//!
//! # The onexit table (measured 2026-10-09)
//!
//! A DLL built `/MD` registers its `atexit` functions with
//! `_register_onexit_function(&module_local_atexit_table, f)`; the table is
//! three words, `_first`, `_last`, `_end`, and the array they bound is a
//! heap block. The CRT stores every word **encoded**. The K3 design assumed
//! the module's own `__security_cookie` was the key. **Measured** on the
//! heap witness's DLL legs (`imp16.dll` and `parker.dll` of
//! `rdex/tests/heap_witness/imp16`, x64 and x86 `/O2 /MD`, a full dump of
//! `witness16.exe`, read with cdb): both DLLs' tables hold one same value,
//! three times, which differs from each DLL's own cookie and **equals
//! `ucrtbase.dll`'s `__security_cookie`** (x64: `0x00002b05c879266d`). The
//! encoding runs inside the CRT DLL, so the key is the cookie of the module
//! the import resolves into, and the formula is the ucrt's
//! `__crt_fast_encode_pointer`: `encode(p) = rotl(p, c mod W) ^ c`,
//! `decode(e) = rotr(e ^ c, c mod W)` (`W` the pointer's bits), under which
//! `encode(null) = c` — what all eight tables of the two DLLs (the `atexit`
//! and the at-quick-exit table of each, on both architectures) hold, and
//! what the door decodes to three nulls: an empty table. The non-empty
//! case, which tells the rotation's direction, is measured on the globals
//! witness built as a DLL (`globals.cpp` with `/LD`, x64 and x86 `/O2 /MD`,
//! loaded by `rdex/tests/dump_corpus/globals_host.c` and dumped by
//! `dump_at.c`): its seven registrations decode, in registration order, to
//! the seven functions the PDB names (six `atexit` destructors and
//! `gw_on_exit`), 7/7 on each architecture.
//!
//! So the key is read, never assumed: the import slot's run-time value
//! names the CRT module, whose load config names its cookie, read from the
//! dump. The certificate is that `_first <= _last <= _end`, all pointer
//! aligned, the array not overlapping the table, and **every** decoded
//! entry at least an address in an executable section of the module (the
//! CRT's contract: it calls every entry); anything else is a `PE0254` and
//! no entry of that table is reported. The entries are charged to
//! [`MAX_ONEXIT_ENTRIES`] before each is read.
//!
//! **An entry's tier** (task K3h). A decoded word that only lands in an
//! executable section is weak evidence: a corrupted or foreign table decodes
//! to such addresses as readily as a real one, so the section alone gives
//! the registration [`Tier::Candidate`] and a `PE0249` naming it. A
//! registration is [`Tier::Observed`] only when its function is a start the
//! function map gives or a function a static `atexit` registration of the
//! image names (task K3e; the witness DLL's x64 `??__F` destructors are
//! leaves with no `.pdata`, in no function map, and are named that way). The
//! table's own item is `Observed` only when every entry is; one weak entry
//! makes it a `Candidate`. The
//! registrations of the table the certified `atexit` wrapper registers in
//! are [`AtexitSource::DumpTable`]; the at-quick-exit table is decoded and
//! certified the same way, and its entries are not `atexit` registrations.
//! An EXE's `atexit` goes to the CRT DLL's own table (`_crt_atexit`; its
//! module-local table holds the `-1` sentinel): `PE0255`.
//!
//! # Arithmetic
//!
//! Every address computed from the image's or the dump's values is checked;
//! one that does not fit is a coded refusal (`PE0244` for a value, `PE0254`
//! for an onexit table), never a panic.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    AtexitRegistration, AtexitSource, Ceilings, ClassRef, ContestedClaim, DataItem, DataMap,
    DataMapInputs, DataMapOptions, DataMapStatus, DumpHints, DumpValue, GlobalType, ItemKind,
    ObjectEdge, PartialReason, ValueOrigin, Width,
};
use crate::cancel::{Cancelled, Checkpoint, PER_ITEM};
use crate::diagnostics::{
    CRT_ENTRY_NOT_FUNCTION, DATA_MAP_CEILING, DATA_MAP_SOURCE_REFUSED, DATA_NOT_CAPTURED,
    DUMP_IMAGE_DIFFERS_FROM_FILE, Diagnostics, INITIALIZER_CLASS_CONTESTED, ONEXIT_TABLE_FOREIGN,
    ONEXIT_TABLE_UNDECODABLE, Refusal,
};
use crate::evidence::{ObservedEvidence, ProofStep, Tier};
use crate::limits::{
    MAX_DATA_CENSUS_JOIN_OBJECTS, MAX_DATA_DUMP_COMPARE_BYTES, MAX_DATA_ITEM_VALUE_BYTES,
    MAX_ONEXIT_ENTRIES,
};
use minidump::Module;
use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait, Stretch};
use remu64::{AccessKind, EmulatorError, Permission};

use crate::minidump_loader::MinidumpLoader;
use crate::minidump_modules::{DumpWithDiskImages, SetModule};
use crate::objects::{Census, ObjectLocation};
use crate::parsed_image::ParsedImage;
use crate::pe_image::PeImage;
use crate::pe_imports::ImportName;
use crate::pe_load_config::read_pe_load_config;

/// The size of one compared piece.
const PIECE: u64 = 4096;

/// The `PE0252` messages one map lists; the rest are counted in one more.
const LISTED: usize = 32;

/// The ceilings the dump door runs under: the registry's, small ones in the
/// tests that reach them.
#[derive(Debug, Clone, Copy)]
pub(super) struct DumpCeilings {
    pub(super) compare_bytes: u64,
    pub(super) join_objects: u64,
    pub(super) onexit_entries: u64,
    pub(super) value_bytes: usize,
}

impl Default for DumpCeilings {
    fn default() -> Self {
        DumpCeilings {
            compare_bytes: MAX_DATA_DUMP_COMPARE_BYTES,
            join_objects: MAX_DATA_CENSUS_JOIN_OBJECTS,
            onexit_entries: MAX_ONEXIT_ENTRIES,
            value_bytes: MAX_DATA_ITEM_VALUE_BYTES,
        }
    }
}

/// What the dump door reads of a dump.
pub(super) trait DumpSource {
    /// The captured ranges, `[start, end)`, sorted and disjoint.
    fn captured(&self) -> &[(u64, u64)];
    /// The dump's bytes at `va`: `false` unless every one is captured.
    fn read_dump(&self, va: u64, buf: &mut [u8]) -> bool;
    /// The module file's bytes at `rva`, as mapped: `false` without a file
    /// or past its image.
    fn read_file(&self, rva: u32, buf: &mut [u8]) -> bool;
    /// Whether the module's file stands in for it.
    fn has_file(&self) -> bool;
    /// The ranges, `[start, end)` as addresses and sorted, where the file
    /// stands in for what the dump did not capture (its headers and the
    /// sections the process cannot write, less the IAT): where the captured
    /// bytes are compared with the file's (task K3h-g). Empty without a file.
    fn served(&self) -> &[(u64, u64)] {
        &[]
    }
    /// The base and the run-time `__security_cookie` of the module holding
    /// `va`, or why they are not read.
    fn cookie_of_module_at(&self, va: u64) -> Result<(u64, u64), String>;
}

/// One section of the module, as the dump door reads it.
#[derive(Debug, Clone)]
pub(super) struct Section {
    pub(super) name: String,
    pub(super) start: u32,
    pub(super) end: u32,
    pub(super) writable: bool,
    pub(super) executable: bool,
}

/// What the dump door reads of the module's image.
#[derive(Debug, Clone)]
pub(super) struct Facts {
    /// 4 or 8.
    pub(super) width: u8,
    pub(super) is_dll: bool,
    pub(super) sections: Vec<Section>,
    /// The image imports `_crt_atexit` or `_register_onexit_function` from a
    /// CRT library.
    pub(super) crt_atexit_import: bool,
}

impl Facts {
    pub(super) fn of(parsed: &ParsedImage<'_>) -> Facts {
        use object::pe;
        let image = parsed.image();
        let mut sections: Vec<Section> = image
            .sections()
            .iter()
            .filter(|s| s.mapped_size != 0)
            .map(|s| Section {
                name: s.name.clone(),
                start: s.rva,
                end: s.end_rva(),
                writable: s.characteristics & pe::IMAGE_SCN_MEM_WRITE.0 != 0,
                executable: s.characteristics
                    & (pe::IMAGE_SCN_MEM_EXECUTE.0 | pe::IMAGE_SCN_CNT_CODE.0)
                    != 0,
            })
            .collect();
        sections.sort_by_key(|s| s.start);
        let crt_atexit_import = parsed
            .imports_with_notes()
            .ok()
            .is_some_and(|(imports, _)| {
                imports.iter().any(|import| {
                    matches!(&import.name, ImportName::Named(name)
                    if name == "_crt_atexit" || name == "_register_onexit_function")
                        && super::crt::is_crt_library(&import.library)
                })
            });
        Facts {
            width: if image.is_64_bit() { 8 } else { 4 },
            is_dll: image.is_dll(),
            sections,
            crt_atexit_import,
        }
    }

    fn section_at(&self, rva: u32) -> Option<&Section> {
        let after = self.sections.partition_point(|s| s.start <= rva);
        let section = self.sections.get(after.checked_sub(1)?)?;
        (rva < section.end).then_some(section)
    }
}

// ===========================================================================
// The door
// ===========================================================================
/// The dump door's body: the static map of the module as the process had
/// it, then [`apply`].
///
/// **The image is the captured one** (task K3h-g). Until then the static map
/// was built from the module's file whenever the disk-image search accepted
/// one, so a module whose file is not what was mapped (a packed or
/// protected image, unpacked at run time) was mapped as its file: on the
/// owner's large real-world dump, a game-engine DLL's dump door gave 44
/// items where the memory door over the same mapped image gave 11,038. Now:
///
/// * the image is read out of the dump with the file under it
///   (`CapturedOverFile`): every captured page is the dump's, and the file
///   fills only the pages the dump did not capture (a writable section too:
///   its file bytes are what the process started from, and the values say
///   they were not captured);
/// * the headers and the section table are the captured ones when captured.
///   Where they differ from the file's (section count, name, RVA, virtual
///   size, characteristics), the file is not that image: it is set aside,
///   the image is read from the dump alone, every value is
///   [`ValueOrigin::Memory`], and a `PE0262` names the first difference;
/// * captured headers that are not a PE's (an anti-dump header scramble),
///   with a file whose identity holds: the file's headers lay out the
///   captured pages, the file fills nothing else, and a `PE0262` says so;
/// * captured bytes of a range the file stands in for that differ from the
///   file's are counted per section in a `PE0262` note ([`apply`]): the
///   captured bytes win.
pub(super) fn of_module(
    loader: &MinidumpLoader<'_>,
    module: &SetModule,
    census: Option<&Census>,
    options: &DataMapOptions,
    checkpoint: &Checkpoint<'_>,
) -> Result<DataMap, Cancelled> {
    let memory = loader.memory_with_disk_images();
    let ceilings = Ceilings::default();
    let base = module.base;
    // The disk-image search reads and maps the module's file (348 MB for a
    // Chromium image): asked per chunk read and per load (task K3h-f).
    let mut file = memory.disk_image_under(base, checkpoint)?;
    let mut set_aside: Option<String> = None;
    let mut image = match file {
        // Every page the dump captured is the dump's; the file, whose
        // identity the search checked, fills every other page of the module.
        Some(disk) => {
            let captured = merged(memory.dump().memory_ranges());
            let filled = CapturedOverFile::new(memory.dump(), base, disk, captured);
            read_image(&filled, base, checkpoint)?
        }
        None => read_image(&memory, base, checkpoint)?,
    };
    match (&image, file) {
        (Ok(captured), Some(disk)) => {
            if let Some(why) = layout_difference(captured, disk) {
                set_aside = Some(format!(
                    "the section table the dump captured for the module at {base:#x} differs from its file's ({why}): the file is not the image the process had, so it is set aside and fills no page, and the map is of the captured pages alone"
                ));
                file = None;
                let dump_alone = read_image(memory.dump(), base, checkpoint)?;
                checkpoint.release(std::mem::replace(&mut image, dump_alone));
            }
        }
        (Err(error), Some(disk)) => {
            let laid_out = FileHeaders::new(memory.dump(), base, disk);
            let read = read_image(&laid_out, base, checkpoint)?;
            if read.is_ok() {
                set_aside = Some(format!(
                    "the headers the dump captured for the module at {base:#x} are not a PE's ({error:#}): the headers of its file, whose identity the disk-image search checked, lay out the captured pages, and the file fills no other page"
                ));
                file = None;
                image = read;
            }
        }
        _ => {}
    }
    let origin = if file.is_some() {
        ValueOrigin::File
    } else {
        ValueOrigin::Memory
    };
    let (mut map, hints, facts) = match image {
        Ok(image) => {
            let parsed = ParsedImage::new(&image);
            let built = super::build_with_hints(
                &parsed,
                &DataMapInputs::new(),
                options,
                &ceilings,
                origin,
                checkpoint,
            );
            let facts = Facts::of(&parsed);
            drop(parsed);
            checkpoint.release(image);
            let (map, hints) = built?;
            (map, hints, facts)
        }
        Err(error) => {
            let mut diagnostics = Diagnostics::new();
            diagnostics.push(super::sources::source_refused(
                "image headers",
                &format!("the module at {base:#x} was not read from the dump: {error:#}"),
            ));
            return Ok(DataMap {
                base,
                items: Vec::new(),
                crt_tables: super::CrtTables::default(),
                atexit: Vec::new(),
                diagnostics,
                status: DataMapStatus::Partial(vec![PartialReason::SourceRefused {
                    source: "image headers",
                }]),
            });
        }
    };
    if let Some(why) = set_aside {
        map.diagnostics.push(Refusal::degraded(
            "dump image",
            why,
            DUMP_IMAGE_DIFFERS_FROM_FILE,
        ));
    }
    let source = LoaderSource::new(loader, &memory, base, file, checkpoint);
    apply(
        &mut map,
        &hints,
        &facts,
        &source,
        census,
        options,
        &DumpCeilings::default(),
        checkpoint,
    )?;
    Ok(map)
}

/// The module at `base` read out of `memory`, `Err(Cancelled)` for a cancel
/// (the partial image freed off the thread).
fn read_image(
    memory: &dyn MemoryTrait,
    base: u64,
    checkpoint: &Checkpoint<'_>,
) -> Result<anyhow::Result<PeImage>, Cancelled> {
    let image = PeImage::from_mapped_memory_under(memory, base, checkpoint);
    if checkpoint.was_cancelled() {
        checkpoint.bury(image);
        return Err(Cancelled);
    }
    Ok(image)
}

/// The first difference between two images' section tables, by count, then
/// per section by name, RVA, virtual size and characteristics (the sizes
/// of raw data are not compared: an image read out of memory states its
/// mapped sizes there).
pub(super) fn layout_difference(captured: &PeImage, file: &PeImage) -> Option<String> {
    let (ours, theirs) = (captured.sections(), file.sections());
    if ours.len() != theirs.len() {
        return Some(format!(
            "{} sections captured, {} in the file",
            ours.len(),
            theirs.len()
        ));
    }
    ours.iter().zip(theirs).enumerate().find_map(|(index, (a, b))| {
        let (what, captured, file) = if a.name != b.name {
            ("name", format!("{:?}", a.name), format!("{:?}", b.name))
        } else if a.rva != b.rva {
            ("RVA", format!("{:#x}", a.rva), format!("{:#x}", b.rva))
        } else if a.virtual_size != b.virtual_size {
            (
                "virtual size",
                format!("{:#x}", a.virtual_size),
                format!("{:#x}", b.virtual_size),
            )
        } else if a.characteristics != b.characteristics {
            (
                "characteristics",
                format!("{:#x}", a.characteristics),
                format!("{:#x}", b.characteristics),
            )
        } else {
            return None;
        };
        Some(format!(
            "section {index}, at RVA {:#x}: its {what} is {captured} captured and {file} in the file",
            a.rva
        ))
    })
}

/// A dump's memory with the module's file under it (task K3h-g): a page the
/// dump captured is the dump's, and every other byte of the module is the
/// file's, headers, writable sections and IAT included. This is the image
/// the static map is built from, the process's where it was captured and
/// the image it started from elsewhere; [`DumpWithDiskImages`] serves less
/// (no writable section, no IAT), because a reader of it takes what it
/// serves for the process's bytes, which the dump door's values do not
/// (they compare and say [`ValueOrigin::NotCaptured`] themselves). Read-only.
pub(super) struct CapturedOverFile<'m> {
    dump: &'m dyn MemoryTrait,
    file: &'m PeImage,
    base: u64,
    /// The dump's captured ranges, sorted and merged.
    captured: Vec<(u64, u64)>,
}

impl<'m> CapturedOverFile<'m> {
    pub(super) fn new(
        dump: &'m dyn MemoryTrait,
        base: u64,
        file: &'m PeImage,
        captured: Vec<(u64, u64)>,
    ) -> Self {
        CapturedOverFile {
            dump,
            file,
            base,
            captured,
        }
    }

    /// Where the dump's next captured range starts above `addr`.
    fn next_captured_after(&self, addr: u64) -> u64 {
        let index = self.captured.partition_point(|&(start, _)| start <= addr);
        self.captured
            .get(index)
            .map_or(u64::MAX, |&(start, _)| start)
    }

    /// The file's bytes at `addr`, up to the next captured range.
    fn file_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let offset = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        // At most a page past `addr`: the image is read a page at a time.
        let room = usize::try_from(self.next_captured_after(addr) - addr)
            .unwrap_or(usize::MAX)
            .min(PIECE as usize);
        let data = crate::work_meter::image(self.file).view_at(offset, room)?;
        Some(MemoryRegionRef {
            address: addr,
            data,
            permissions: Permission::READ,
        })
    }
}

impl MemoryTrait for CapturedOverFile<'_> {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.dump
            .find_region(addr)
            .or_else(|| self.file_region(addr))
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        match self.dump.permissions(addr) {
            Ok(permissions) => Ok(permissions),
            Err(error) => match self.file_region(addr) {
                Some(region) => Ok(region.permissions),
                None => Err(error),
            },
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "the dump door's captured-over-file view is read-only".into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "the dump door's captured-over-file view is read-only".into(),
        ))
    }

    fn protect(&mut self, addr: u64, size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::PermissionDenied {
            address: addr,
            size,
            kind: AccessKind::Write,
        })
    }
}

/// A dump's memory with the headers of the module's file over the module's
/// header page (task K3h-g): the headers of a module whose headers the dump
/// did not capture, and how the captured pages of a module whose captured
/// headers are not a PE's are laid out. Read-only.
pub(super) struct FileHeaders<'m> {
    inner: &'m dyn MemoryTrait,
    base: u64,
    headers: Vec<u8>,
}

impl<'m> FileHeaders<'m> {
    pub(super) fn new(inner: &'m dyn MemoryTrait, base: u64, file: &PeImage) -> Self {
        // `SizeOfHeaders` rounded up to the page the loader maps it in.
        let span = usize::try_from(file.size_of_headers())
            .ok()
            .and_then(|n| n.checked_next_multiple_of(PIECE as usize))
            .unwrap_or(0);
        let headers = crate::work_meter::image(file)
            .get(0..span.min(file.image().len()))
            .map(|bytes| bytes.into_owned())
            .unwrap_or_default();
        FileHeaders {
            inner,
            base,
            headers,
        }
    }

    /// The offset of `addr` inside the header span.
    fn in_headers(&self, addr: u64) -> Option<usize> {
        let offset = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        (offset < self.headers.len()).then_some(offset)
    }
}

impl MemoryTrait for FileHeaders<'_> {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        match self.in_headers(addr) {
            Some(offset) => Some(MemoryRegionRef {
                address: addr,
                data: &self.headers[offset..],
                permissions: Permission::READ,
            }),
            None => {
                let region = self.inner.find_region(addr)?;
                // A region of the dump that starts below the header span and
                // runs into it is cut at the span's start.
                if addr < self.base {
                    let room = usize::try_from(self.base - addr).unwrap_or(usize::MAX);
                    let skip = usize::try_from(addr - region.address).ok()?;
                    let data = region.data.get(skip..)?;
                    return Some(MemoryRegionRef {
                        address: addr,
                        data: &data[..data.len().min(room)],
                        permissions: region.permissions,
                    });
                }
                Some(region)
            }
        }
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        let span_end = self.base.saturating_add(self.headers.len() as u64);
        if self.in_headers(addr).is_some() {
            return Stretch::Held { end: span_end };
        }
        let cut = |end: u64| {
            if addr < self.base {
                end.min(self.base)
            } else {
                end
            }
        };
        match self.inner.stretch_at(addr) {
            Stretch::Held { end } => Stretch::Held { end: cut(end) },
            Stretch::Absent { end } => Stretch::Absent { end: cut(end) },
            Stretch::Zero { end } => Stretch::Zero { end: cut(end) },
            other => other,
        }
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        match self.in_headers(addr) {
            Some(_) => Ok(Permission::READ),
            None => self.inner.permissions(addr),
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "the dump door's header overlay is a read-only view".into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "the dump door's header overlay is a read-only view".into(),
        ))
    }

    fn protect(&mut self, addr: u64, size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::PermissionDenied {
            address: addr,
            size,
            kind: AccessKind::Write,
        })
    }
}

/// The dump as [`DumpSource`] reads it: the loader's captured ranges, the
/// raw dump's bytes, the module's file.
struct LoaderSource<'l, 'c, 'p> {
    loader: &'l MinidumpLoader<'l>,
    memory: &'l DumpWithDiskImages<'l>,
    file: Option<&'l PeImage>,
    captured: Vec<(u64, u64)>,
    /// Where the file stands in, when it is not set aside.
    served: Vec<(u64, u64)>,
    checkpoint: &'c Checkpoint<'p>,
}

impl<'l, 'c, 'p> LoaderSource<'l, 'c, 'p> {
    fn new(
        loader: &'l MinidumpLoader<'l>,
        memory: &'l DumpWithDiskImages<'l>,
        base: u64,
        file: Option<&'l PeImage>,
        checkpoint: &'c Checkpoint<'p>,
    ) -> Self {
        let served = match file {
            Some(_) => memory.served_ranges(base).unwrap_or_default(),
            None => Vec::new(),
        };
        LoaderSource {
            loader,
            memory,
            file,
            captured: merged(memory.dump().memory_ranges()),
            served,
            checkpoint,
        }
    }
}

/// `ranges` sorted, with the overlapping and adjacent ones merged.
fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|(start, end)| start < end);
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

impl DumpSource for LoaderSource<'_, '_, '_> {
    fn captured(&self) -> &[(u64, u64)] {
        &self.captured
    }

    fn read_dump(&self, va: u64, buf: &mut [u8]) -> bool {
        use remu64::memory::MemoryTrait;
        crate::work_meter::read(buf.len());
        self.memory.dump().read(va, buf).is_ok()
    }

    fn read_file(&self, rva: u32, buf: &mut [u8]) -> bool {
        let Some(file) = self.file else {
            return false;
        };
        let start = rva as usize;
        let Some(end) = start.checked_add(buf.len()) else {
            return false;
        };
        match crate::work_meter::image(file).get(start..end) {
            Some(bytes) => {
                buf.copy_from_slice(&bytes);
                true
            }
            None => false,
        }
    }

    fn has_file(&self) -> bool {
        self.file.is_some()
    }

    fn served(&self) -> &[(u64, u64)] {
        &self.served
    }

    fn cookie_of_module_at(&self, va: u64) -> Result<(u64, u64), String> {
        let module = self
            .loader
            .get_modules()
            .iter()
            .find(|m| {
                va >= m.base_address()
                    && u128::from(va) < u128::from(m.base_address()) + u128::from(m.size())
            })
            .ok_or_else(|| format!("{va:#x} lies in no module the dump lists"))?;
        let base = module.base_address();
        let owned;
        let image = match self
            .memory
            .disk_image_under(base, self.checkpoint)
            .map_err(|_| {
                format!("the search for the image of the module at {base:#x} was cancelled")
            })? {
            Some(image) => {
                // Task ARCH-AUDIT-2a1, D2: the CRT module's file says where
                // the cookie is only when its layout is the captured one.
                if let Ok(Some(difference)) = crate::process_snapshot::captured_layout_difference(
                    self.memory.dump(),
                    base,
                    module.size(),
                    false,
                    image,
                ) {
                    return Err(format!(
                        "{DUMP_IMAGE_DIFFERS_FROM_FILE}: the file of the module at {base:#x} is set aside, its section table differs from the one the dump captured ({difference}), so the cookie's address is not read from it"
                    ));
                }
                image
            }
            None => {
                owned = PeImage::from_mapped_memory_under(self.memory, base, self.checkpoint)
                    .map_err(|e| format!("the module at {base:#x} was not read: {e:#}"))?;
                &owned
            }
        };
        let width = if image.is_64_bit() { 8 } else { 4 };
        let cookie_va = match read_pe_load_config(image) {
            Ok(Some(config)) => config.security_cookie_va,
            Ok(None) => None,
            Err(e) => {
                return Err(format!(
                    "the load config of the module at {base:#x} was not read: {e:#}"
                ));
            }
        }
        .ok_or_else(|| format!("the module at {base:#x} states no SecurityCookie"))?;
        let mut word = [0u8; 8];
        if !self.read_dump(cookie_va, &mut word[..width]) {
            return Err(format!(
                "the cookie of the module at {base:#x}, at {cookie_va:#x}, is not captured"
            ));
        }
        Ok((base, u64::from_le_bytes(word)))
    }
}

// ===========================================================================
// What a dump adds to a map
// ===========================================================================

/// The run's spending and findings.
struct Run<'a, 'c, 'p> {
    base: u64,
    facts: &'a Facts,
    source: &'a dyn DumpSource,
    census: Option<&'a Census>,
    ceilings: DumpCeilings,
    evidence: (String, String),
    compared: u64,
    compare_capped: bool,
    joined: u64,
    join_capped: bool,
    overflowed: Vec<String>,
    diagnostics: Vec<Refusal>,
    partial: Vec<PartialReason>,
    stride: crate::cancel::Stride<'c, 'p>,
}

/// Everything the dump says of `map`: values, the census join, the onexit
/// tables. `Err` only for a cancel.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply(
    map: &mut DataMap,
    hints: &DumpHints,
    facts: &Facts,
    source: &dyn DumpSource,
    census: Option<&Census>,
    options: &DataMapOptions,
    ceilings: &DumpCeilings,
    checkpoint: &Checkpoint<'_>,
) -> Result<(), Cancelled> {
    let evidence = options
        .dump
        .clone()
        .unwrap_or_else(|| ("minidump".to_string(), "unspecified".to_string()));
    let mut run = Run {
        base: map.base,
        facts,
        source,
        census,
        ceilings: *ceilings,
        evidence,
        compared: 0,
        compare_capped: false,
        joined: 0,
        join_capped: false,
        overflowed: Vec::new(),
        diagnostics: Vec::new(),
        partial: Vec::new(),
        stride: checkpoint.stride(PER_ITEM),
    };
    let mut items = std::mem::take(&mut map.items);
    let valued = values(&mut items, &mut run);
    map.items = items;
    valued?;
    not_captured(&mut run)?;
    file_differences(&mut run)?;
    if let Some(census) = census {
        join(map, census, &mut run)?;
    }
    onexit(map, hints, &mut run)?;
    run.finish(map);
    Ok(())
}

impl Run<'_, '_, '_> {
    fn tick(&mut self) -> Result<(), Cancelled> {
        if self.stride.tick() {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }

    /// Charge `n` compared bytes before reading them: `false` once the
    /// ceiling is reached.
    fn charge_compare(&mut self, n: u64) -> bool {
        match self.compared.checked_add(n) {
            Some(total) if total <= self.ceilings.compare_bytes => {
                self.compared = total;
                true
            }
            _ => {
                self.compare_capped = true;
                false
            }
        }
    }

    /// Charge one census object before comparing it.
    fn charge_join(&mut self) -> bool {
        if self.joined < self.ceilings.join_objects {
            self.joined += 1;
            true
        } else {
            self.join_capped = true;
            false
        }
    }

    fn observed(&self, objects: u64) -> Tier {
        Tier::observed(ObservedEvidence::dump(
            self.evidence.0.clone(),
            self.evidence.1.clone(),
            objects,
        ))
    }

    /// The diagnostics and partial reasons into the map.
    fn finish(self, map: &mut DataMap) {
        let mut partial = self.partial;
        let mut diagnostics = self.diagnostics;
        if self.compare_capped {
            diagnostics.push(Refusal::degraded(
                "data map ceiling",
                format!(
                    "the dump door compares at most {} bytes of a module's data with its file (MAX_DATA_DUMP_COMPARE_BYTES) and compared {}: the items past it keep the value `memory`, not told apart",
                    self.ceilings.compare_bytes, self.compared
                ),
                DATA_MAP_CEILING,
            ));
            partial.push(PartialReason::Ceiling {
                limit: "MAX_DATA_DUMP_COMPARE_BYTES",
                cap: self.ceilings.compare_bytes,
                reached: self.compared,
            });
        }
        if self.join_capped {
            diagnostics.push(Refusal::degraded(
                "data map ceiling",
                format!(
                    "the dump door examines at most {} census objects at the module's globals (MAX_DATA_CENSUS_JOIN_OBJECTS) and examined {}: the globals past it keep their static tier",
                    self.ceilings.join_objects, self.joined
                ),
                DATA_MAP_CEILING,
            ));
            partial.push(PartialReason::Ceiling {
                limit: "MAX_DATA_CENSUS_JOIN_OBJECTS",
                cap: self.ceilings.join_objects,
                reached: self.joined,
            });
        }
        if !self.overflowed.is_empty() {
            let listed: Vec<&str> = self.overflowed.iter().take(8).map(String::as_str).collect();
            diagnostics.push(Refusal::degraded(
                "dump values",
                format!(
                    "the data map is built without the dump's values of {} item(s), whose address does not fit above the base {:#x}: {}",
                    self.overflowed.len(),
                    self.base,
                    listed.join("; ")
                ),
                DATA_MAP_SOURCE_REFUSED,
            ));
            partial.push(PartialReason::SourceRefused {
                source: "dump values",
            });
        }
        map.diagnostics.entries.extend(diagnostics);
        if !partial.is_empty() {
            match &mut map.status {
                DataMapStatus::Partial(reasons) => reasons.extend(partial),
                status => *status = DataMapStatus::Partial(partial),
            }
        }
    }
}

// ===========================================================================
// Values
// ===========================================================================

/// Whether an item's word may point into a census object.
fn is_pointer(kind: &ItemKind, width: u8) -> bool {
    match kind {
        ItemKind::Pointer { .. } | ItemKind::ImportSlot { .. } => true,
        ItemKind::Global {
            ty: GlobalType::Header(super::HeaderGlobal::GuardCheckIcall),
        } => true,
        ItemKind::Unknown {
            width: Width::Accessed { bytes, .. },
        } => *bytes == width,
        _ => false,
    }
}

/// Every item's value, at every level.
fn values(items: &mut [DataItem], run: &mut Run<'_, '_, '_>) -> Result<(), Cancelled> {
    for item in items.iter_mut() {
        run.tick()?;
        value_of(item, run);
        values(&mut item.children, run)?;
    }
    Ok(())
}

/// One item's value and current bytes.
fn value_of(item: &mut DataItem, run: &mut Run<'_, '_, '_>) {
    let (Some(start), Some(end)) = (
        run.base.checked_add(u64::from(item.start)),
        run.base.checked_add(u64::from(item.end)),
    ) else {
        run.overflowed
            .push(format!("RVA {:#x}..{:#x}", item.start, item.end));
        item.value = ValueOrigin::Memory;
        item.current = None;
        return;
    };
    let has_file = run.source.has_file();
    let keep = run.ceilings.value_bytes;
    let mut bytes: Vec<u8> = Vec::new();
    let mut captured_any = false;
    let mut differs = false;
    let mut missing = false;
    // Two buffers of one piece each: a read never sizes memory by a value.
    let mut dump_piece = [0u8; PIECE as usize];
    let mut file_piece = [0u8; PIECE as usize];
    let mut at = start;
    while at < end {
        if run.compare_capped {
            item.value = ValueOrigin::Memory;
            item.current = None;
            return;
        }
        let captured = run.source.captured();
        let after = captured.partition_point(|r| r.0 <= at);
        let holding = after
            .checked_sub(1)
            .and_then(|i| captured.get(i))
            .filter(|r| at < r.1);
        match holding {
            Some(&(_, range_end)) => {
                let stop = range_end.min(end);
                while at < stop {
                    let n = (stop - at).min(PIECE);
                    if !run.charge_compare(n) {
                        item.value = ValueOrigin::Memory;
                        item.current = None;
                        return;
                    }
                    // `n` is at most PIECE.
                    let dump = &mut dump_piece[..n as usize];
                    if !run.source.read_dump(at, dump) {
                        missing = true;
                    } else {
                        captured_any = true;
                        if has_file {
                            let file = &mut file_piece[..n as usize];
                            // `at - base` fits: `at` lies in [start, end).
                            let rva = u32::try_from(at - run.base).unwrap_or(u32::MAX);
                            if !run.source.read_file(rva, file) || *file != *dump {
                                differs = true;
                            }
                        }
                        let room = keep.saturating_sub(bytes.len());
                        bytes.extend_from_slice(&dump[..room.min(dump.len())]);
                    }
                    at += n;
                }
            }
            None => {
                let next = captured.get(after).map_or(end, |r| r.0.min(end));
                // One unit for the gap itself, then its bytes where a file
                // stands in.
                if !run.charge_compare(1) {
                    item.value = ValueOrigin::Memory;
                    item.current = None;
                    return;
                }
                let rva = u32::try_from(at - run.base).unwrap_or(u32::MAX);
                let stands_in = has_file
                    && run
                        .facts
                        .section_at(rva)
                        .is_some_and(|s| !s.writable && u64::from(s.end) >= next - run.base);
                if !stands_in {
                    missing = true;
                } else {
                    while at < next && bytes.len() < keep {
                        let n = (next - at).min((keep - bytes.len()) as u64).min(PIECE);
                        if !run.charge_compare(n) {
                            item.value = ValueOrigin::Memory;
                            item.current = None;
                            return;
                        }
                        let file = &mut file_piece[..n as usize];
                        let rva = u32::try_from(at - run.base).unwrap_or(u32::MAX);
                        if run.source.read_file(rva, file) {
                            bytes.extend_from_slice(file);
                        } else {
                            missing = true;
                            break;
                        }
                        at += n;
                    }
                }
                at = next;
            }
        }
    }
    item.value = if missing {
        ValueOrigin::NotCaptured
    } else if !captured_any {
        item.value
    } else if !has_file {
        ValueOrigin::Memory
    } else if differs {
        ValueOrigin::DumpDiffers
    } else {
        ValueOrigin::DumpEqualsFile
    };
    if missing {
        item.current = None;
        return;
    }
    let len = u64::from(item.end - item.start);
    let word = (len == u64::from(run.facts.width) && bytes.len() as u64 == len).then(|| {
        let mut w = [0u8; 8];
        w[..bytes.len()].copy_from_slice(&bytes);
        u64::from_le_bytes(w)
    });
    let points_into = match (word, run.census) {
        (Some(word), Some(census)) if is_pointer(&item.kind, run.facts.width) => {
            census.object_at(word).map(|object| ObjectEdge {
                start: object.start,
                width: object.width,
            })
        }
        _ => None,
    };
    item.current = Some(DumpValue {
        truncated: (bytes.len() as u64) < len,
        bytes,
        word,
        points_into,
    });
}

/// A `PE0261` per data section with bytes the dump does not capture and no
/// file stands in for.
fn not_captured(run: &mut Run<'_, '_, '_>) -> Result<(), Cancelled> {
    let has_file = run.source.has_file();
    let mut found = Vec::new();
    for section in &run.facts.sections {
        if section.executable || (has_file && !section.writable) {
            continue;
        }
        let (Some(start), Some(end)) = (
            run.base.checked_add(u64::from(section.start)),
            run.base.checked_add(u64::from(section.end)),
        ) else {
            continue;
        };
        let captured = run.source.captured();
        let mut held = 0u64;
        let mut i = captured.partition_point(|r| r.1 <= start);
        while let Some(&(a, b)) = captured.get(i) {
            if run.stride.tick() {
                return Err(Cancelled);
            }
            if a >= end {
                break;
            }
            held += b.min(end) - a.max(start);
            i += 1;
        }
        let size = end - start;
        if held < size {
            found.push((section.name.clone(), start, size - held, size));
        }
    }
    for (name, start, missing, size) in found {
        run.diagnostics.push(Refusal::degraded(
            format!("section {name}"),
            format!(
                "the dump does not capture {missing} of the {size} bytes of the section {name} at {start:#x}, and no file stands in for them: the items over them carry the value `not captured`"
            ),
            DATA_NOT_CAPTURED,
        ));
    }
    Ok(())
}

/// A `PE0262` note counting, per section, the captured bytes the file
/// stands in for ([`DumpSource::served`]) that differ from the file's (task
/// K3h-g): the captured bytes are the map's either way. The work is the
/// captured part of the served ranges, which lie inside the module, so it
/// is bounded by `SizeOfImage` (at most `MAX_IMAGE_SIZE`); each 4 KiB piece
/// asks the probe before it is read.
fn file_differences(run: &mut Run<'_, '_, '_>) -> Result<(), Cancelled> {
    let source = run.source;
    let served = source.served();
    if served.is_empty() {
        return Ok(());
    }
    let mut per: BTreeMap<String, u64> = BTreeMap::new();
    let mut dump_piece = [0u8; PIECE as usize];
    let mut file_piece = [0u8; PIECE as usize];
    for &(start, end) in served {
        let captured = source.captured();
        let mut i = captured.partition_point(|r| r.1 <= start);
        while let Some(&(a, b)) = captured.get(i) {
            if a >= end {
                break;
            }
            let mut at = a.max(start);
            let stop = b.min(end);
            while at < stop {
                if run.stride.tick() {
                    return Err(Cancelled);
                }
                // `n` is at most PIECE.
                let n = (stop - at).min(PIECE);
                let Some(rva) = at
                    .checked_sub(run.base)
                    .and_then(|offset| u32::try_from(offset).ok())
                else {
                    break;
                };
                let dump = &mut dump_piece[..n as usize];
                let file = &mut file_piece[..n as usize];
                if source.read_dump(at, dump) && source.read_file(rva, file) && dump != file {
                    let differing = dump.iter().zip(file.iter()).filter(|(x, y)| x != y).count();
                    let name = run
                        .facts
                        .section_at(rva)
                        .map_or_else(|| "headers".to_string(), |s| s.name.clone());
                    let count = per.entry(name).or_default();
                    *count = count.saturating_add(differing as u64);
                }
                at += n;
            }
            i += 1;
        }
    }
    if !per.is_empty() {
        let listed: Vec<String> = per
            .iter()
            .take(LISTED)
            .map(|(name, n)| format!("{name:?} {n}"))
            .collect();
        run.diagnostics.push(Refusal::note(
            "dump image",
            format!(
                "captured bytes of the module at {:#x} differ from its file where the file would stand in for them (the headers and the sections the process cannot write), in bytes per section: {}; the captured bytes are the map's",
                run.base,
                listed.join(", ")
            ),
            DUMP_IMAGE_DIFFERS_FROM_FILE,
        ));
    }
    Ok(())
}

// ===========================================================================
// The census join
// ===========================================================================

/// The class a vftable names, as the map knows it, by address point.
fn vtable_classes(items: &[DataItem], out: &mut BTreeMap<u32, Option<ClassRef>>) {
    for item in items {
        if let ItemKind::VTable { class } = &item.kind
            && let Some(point) = item.address_point()
        {
            out.insert(point, class.clone());
        }
        vtable_classes(&item.children, out);
    }
}

/// Whether the census's class (by its vftable) is the static claim's.
fn agrees(
    claim: &ClassRef,
    census: Option<&ClassRef>,
    heads: &[u64],
    vftable: u64,
) -> Option<bool> {
    if let Some(census) = census {
        return Some(match (&claim.key, &census.key) {
            (Some(a), Some(b)) => a == b,
            _ => claim.name == census.name,
        });
    }
    (!heads.is_empty()).then(|| heads.contains(&vftable))
}

/// What the census says at one start.
enum Seen {
    /// Every object there names the claim's class: `(width, vftable)` each.
    Agree(Vec<(u8, u64)>),
    /// An object names another class.
    Disagree {
        width: u8,
        vftable: u64,
        class: Option<ClassRef>,
        exactness: crate::objects::ClassExactness,
    },
    /// No object there, or none whose class the map can compare.
    Nothing,
    /// The ceiling was reached.
    Capped,
}

fn seen_at(
    start: u64,
    claim: &ClassRef,
    heads: &[u64],
    census: &Census,
    classes: &BTreeMap<u32, Option<ClassRef>>,
    run: &mut Run<'_, '_, '_>,
) -> Result<Seen, Cancelled> {
    let mut agree = Vec::new();
    let mut i = census.objects.partition_point(|o| o.start < start);
    while let Some(object) = census.objects.get(i) {
        if object.start != start {
            break;
        }
        run.tick()?;
        if !run.charge_join() {
            return Ok(Seen::Capped);
        }
        i += 1;
        if object.location != ObjectLocation::Global {
            continue;
        }
        let class = object
            .class_vftable
            .checked_sub(run.base)
            .and_then(|rva| u32::try_from(rva).ok())
            .and_then(|rva| classes.get(&rva))
            .and_then(Option::as_ref);
        match agrees(claim, class, heads, object.class_vftable) {
            Some(true) => agree.push((object.width, object.class_vftable)),
            Some(false) => {
                return Ok(Seen::Disagree {
                    width: object.width,
                    vftable: object.class_vftable,
                    class: class.cloned(),
                    exactness: object.exactness,
                });
            }
            None => {}
        }
    }
    Ok(if agree.is_empty() {
        Seen::Nothing
    } else {
        Seen::Agree(agree)
    })
}

/// The census join over the map's class globals.
fn join(map: &mut DataMap, census: &Census, run: &mut Run<'_, '_, '_>) -> Result<(), Cancelled> {
    let mut classes = BTreeMap::new();
    vtable_classes(&map.items, &mut classes);
    let mut contested = 0usize;
    let mut observed: Vec<u32> = Vec::new();
    for item in &mut map.items {
        if run.join_capped {
            break;
        }
        if !matches!(item.tier, Tier::Inferred | Tier::Candidate | Tier::Proven) {
            continue;
        }
        let (claim, starts): (ClassRef, Vec<u64>) = match &item.kind {
            ItemKind::Global {
                ty: GlobalType::Class { class, .. },
            } => match run.base.checked_add(u64::from(item.start)) {
                Some(va) => (class.clone(), vec![va]),
                None => continue,
            },
            ItemKind::Global {
                ty:
                    GlobalType::ClassArray {
                        class,
                        count,
                        stride,
                    },
            } => {
                let mut starts = Vec::new();
                let mut ok = true;
                for i in 0..u64::from(*count) {
                    run.tick()?;
                    if !run.charge_join() {
                        ok = false;
                        break;
                    }
                    match i
                        .checked_mul(u64::from(*stride))
                        .and_then(|d| run.base.checked_add(u64::from(item.start))?.checked_add(d))
                    {
                        Some(va) => starts.push(va),
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                (class.clone(), starts)
            }
            _ => continue,
        };
        let heads: Vec<u64> = item
            .proofs
            .iter()
            .filter_map(|p| match p {
                ProofStep::InitFinalStore { global, head, .. } if starts.contains(global) => {
                    Some(*head)
                }
                _ => None,
            })
            .collect();
        let mut agreeing = Vec::new();
        let mut verdict = Some(true);
        for &start in &starts {
            match seen_at(start, &claim, &heads, census, &classes, run)? {
                Seen::Agree(objects) => {
                    agreeing.extend(objects.into_iter().map(|(w, v)| (start, w, v)));
                }
                Seen::Nothing => verdict = verdict.and(None),
                Seen::Capped => {
                    verdict = None;
                    break;
                }
                Seen::Disagree {
                    width,
                    vftable,
                    class,
                    exactness,
                } => {
                    contested += 1;
                    if contested <= LISTED {
                        run.diagnostics.push(Refusal::degraded(
                            format!("global at {start:#x}"),
                            format!(
                                "the static sources name the global at {start:#x} a `{}` ({}), and the dump's census reports a {}-bit object there of class {} (vftable {vftable:#x}, {}): a destroyed global, a stale base vptr or a reassignment would each explain it, so neither class is claimed",
                                claim.name,
                                item.tier.name(),
                                u32::from(width) * 8,
                                class
                                    .as_ref()
                                    .map_or_else(|| "unnamed".to_string(), |c| format!("`{}`", c.name)),
                                exactness.name()
                            ),
                            INITIALIZER_CLASS_CONTESTED,
                        ));
                    }
                    let census_claim = ContestedClaim {
                        start: item.start,
                        end: item.end,
                        kind: ItemKind::Global {
                            ty: GlobalType::Class {
                                class: class.unwrap_or_else(|| ClassRef {
                                    name: format!("vftable {vftable:#x}"),
                                    id: None,
                                    key: None,
                                }),
                                exactness,
                            },
                        },
                        name: None,
                        tier: run.observed(1),
                        proofs: vec![ProofStep::InitCensusGlobal {
                            global: start,
                            width,
                            vftable,
                        }],
                        code: Some(INITIALIZER_CLASS_CONTESTED),
                    };
                    let static_claim = ContestedClaim {
                        start: item.start,
                        end: item.end,
                        kind: std::mem::replace(
                            &mut item.kind,
                            ItemKind::Unknown {
                                width: Width::NotAccessed,
                            },
                        ),
                        name: item.name.take(),
                        tier: item.tier.clone(),
                        proofs: std::mem::take(&mut item.proofs),
                        code: Some(INITIALIZER_CLASS_CONTESTED),
                    };
                    item.contested.push(static_claim);
                    item.contested.push(census_claim);
                    verdict = Some(false);
                    break;
                }
            }
        }
        if verdict == Some(true) && !agreeing.is_empty() {
            item.tier = run.observed(agreeing.len() as u64);
            for (start, width, vftable) in agreeing {
                item.proofs.push(ProofStep::InitCensusGlobal {
                    global: start,
                    width,
                    vftable,
                });
            }
            observed.push(item.start);
        }
    }
    if contested > LISTED {
        run.diagnostics.push(Refusal::degraded(
            "census join",
            format!(
                "{} more global(s) whose static class the dump's census contradicts are contested, as above",
                contested - LISTED
            ),
            INITIALIZER_CLASS_CONTESTED,
        ));
    }
    // The CRT entries that construct an observed global say so too.
    for table in &mut map.crt_tables.found {
        for entry in &mut table.entries {
            for construction in &mut entry.constructs {
                if observed.binary_search(&construction.global).is_ok() {
                    let item = map.items.iter().find(|i| i.start == construction.global);
                    if let Some(item) = item {
                        construction.tier = item.tier.clone();
                        construction.proofs.extend(
                            item.proofs
                                .iter()
                                .filter(|p| matches!(p, ProofStep::InitCensusGlobal { .. }))
                                .cloned(),
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

// ===========================================================================
// The onexit table
// ===========================================================================

/// `encode(p) = rotl(p, c mod W) ^ c`, undone, on `width` bytes.
pub(super) fn decode(word: u64, cookie: u64, width: u8) -> u64 {
    if width == 4 {
        let c = cookie as u32;
        u64::from((word as u32 ^ c).rotate_right(c % 32))
    } else {
        (word ^ cookie).rotate_right((cookie % 64) as u32)
    }
}

/// Every located onexit table of a DLL, decoded; `PE0255` for an EXE.
fn onexit(
    map: &mut DataMap,
    hints: &DumpHints,
    run: &mut Run<'_, '_, '_>,
) -> Result<(), Cancelled> {
    if !run.facts.is_dll {
        if run.facts.crt_atexit_import || !hints.onexit.is_empty() {
            run.diagnostics.push(Refusal::note(
                "onexit table",
                "the image is an EXE: its `atexit` registrations go to the CRT DLL's own table (`_crt_atexit`; its module-local table holds the `-1` sentinel), which lives in the CRT DLL's memory and is not read",
                ONEXIT_TABLE_FOREIGN,
            ));
        }
        return Ok(());
    }
    // One decode per table, the first call that locates it kept.
    let mut tables: BTreeMap<u32, (u64, u32, bool)> = BTreeMap::new();
    for (call, atexit) in &hints.onexit {
        let entry = tables
            .entry(call.table)
            .or_insert((call.site, call.slot, *atexit));
        entry.2 |= *atexit;
    }
    // A decoded entry is a function entry by the function map or by a static
    // `atexit` registration of the image (task K3e); by the CRT's contract
    // alone — it calls every entry — an address in an executable section is
    // decodable but only a candidate (task K3h).
    let registered: BTreeSet<u32> = map
        .atexit
        .iter()
        .filter(|r| matches!(r.source, AtexitSource::Static { .. }))
        .map(|r| r.function)
        .collect();
    let entries = Entries {
        starts: &hints.function_starts,
        registered: &registered,
    };
    for (table, (site, slot, atexit)) in tables {
        run.tick()?;
        match decode_table(table, site, slot, &entries, run)? {
            Ok(decoded) => {
                weak_entries(table, &decoded, run);
                record(map, table, site, atexit, decoded, run);
            }
            Err(why) => run.diagnostics.push(Refusal::degraded(
                "onexit table",
                format!(
                    "the onexit table at {:#x}, which the call at {site:#x} hands to `_register_onexit_function`, is not decoded: {why}; none of its entries is reported",
                    run.base.saturating_add(u64::from(table))
                ),
                ONEXIT_TABLE_UNDECODABLE,
            )),
        }
    }
    Ok(())
}

/// What makes a decoded entry a function entry.
struct Entries<'a> {
    /// The function map's starts, sorted.
    starts: &'a [u32],
    /// The functions the image's static `atexit` registrations name.
    registered: &'a BTreeSet<u32>,
}

/// How strongly a decoded entry is a function entry of the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evidence {
    /// A start the function map gives, or a function a static `atexit`
    /// registration names: the registration can be `Observed`.
    Function,
    /// Only an address in an executable section: decodable, a `Candidate`.
    Executable,
}

impl Entries<'_> {
    /// `None` for an address that is no function entry by any rule.
    fn holds(&self, rva: u32, facts: &Facts) -> Option<Evidence> {
        if self.starts.binary_search(&rva).is_ok() || self.registered.contains(&rva) {
            Some(Evidence::Function)
        } else if facts.section_at(rva).is_some_and(|s| s.executable) {
            Some(Evidence::Executable)
        } else {
            None
        }
    }
}

/// A table decoded: the key's module, and each entry's function RVA with
/// the evidence that it is a function entry.
struct Decoded {
    key_module: u64,
    functions: Vec<(u32, Evidence)>,
}

/// A `PE0249` for the entries of a decoded table that only an executable
/// section vouches for: kept, at `Candidate`.
fn weak_entries(table: u32, decoded: &Decoded, run: &mut Run<'_, '_, '_>) {
    let weak: Vec<(usize, u32)> = decoded
        .functions
        .iter()
        .enumerate()
        .filter(|(_, (_, evidence))| *evidence == Evidence::Executable)
        .map(|(slot, (rva, _))| (slot, *rva))
        .collect();
    if weak.is_empty() {
        return;
    }
    let listed: Vec<String> = weak
        .iter()
        .take(LISTED)
        .map(|(slot, rva)| {
            format!(
                "slot {slot} at {:#x}",
                run.base.saturating_add(u64::from(*rva))
            )
        })
        .collect();
    let more = weak.len().saturating_sub(LISTED);
    let more = if more == 0 {
        String::new()
    } else {
        format!(" and {more} more")
    };
    run.diagnostics.push(Refusal::degraded(
        "onexit table",
        format!(
            "{} entr(ies) of the onexit table at {:#x} decode only to addresses in an executable section ({}{more}): no start the function map gives and no function a static `atexit` registration names, so each is kept as a candidate",
            weak.len(),
            run.base.saturating_add(u64::from(table)),
            listed.join(", ")
        ),
        CRT_ENTRY_NOT_FUNCTION,
    ));
}

/// One table read and decoded, or why not.
fn decode_table(
    table: u32,
    site: u64,
    slot: u32,
    entries: &Entries<'_>,
    run: &mut Run<'_, '_, '_>,
) -> Result<Result<Decoded, String>, Cancelled> {
    let _ = site;
    let width = run.facts.width;
    let w = u64::from(width);
    let read_word = |run: &Run<'_, '_, '_>, va: u64| -> Option<u64> {
        let mut bytes = [0u8; 8];
        run.source
            .read_dump(va, &mut bytes[..usize::from(width)])
            .then(|| u64::from_le_bytes(bytes))
    };
    let Some(table_va) = run.base.checked_add(u64::from(table)) else {
        return Ok(Err(format!(
            "its address does not fit above the base {:#x}",
            run.base
        )));
    };
    let Some(slot_va) = run.base.checked_add(u64::from(slot)) else {
        return Ok(Err(format!(
            "the import slot's address does not fit above the base {:#x}",
            run.base
        )));
    };
    let Some(provider) = read_word(run, slot_va) else {
        return Ok(Err(format!(
            "the `_register_onexit_function` import slot at {slot_va:#x} is not captured, so the CRT module that encodes the table is not known"
        )));
    };
    let (key_module, cookie) = match run.source.cookie_of_module_at(provider) {
        Ok(key) => key,
        // A search the cancel stopped is no refusal of the table.
        Err(_) if run.stride.was_cancelled() => return Err(Cancelled),
        Err(why) => return Ok(Err(format!("the CRT's key is not read: {why}"))),
    };
    let mut bounds = [0u64; 3];
    for (i, bound) in bounds.iter_mut().enumerate() {
        let Some(va) = (i as u64)
            .checked_mul(w)
            .and_then(|d| table_va.checked_add(d))
        else {
            return Ok(Err("its words do not fit in the address space".to_string()));
        };
        let Some(word) = read_word(run, va) else {
            return Ok(Err(format!("its word at {va:#x} is not captured")));
        };
        *bound = decode(word, cookie, width);
    }
    let [first, last, end] = bounds;
    if !(first <= last && last <= end) {
        return Ok(Err(format!(
            "its bounds decode out of order: _first {first:#x}, _last {last:#x}, _end {end:#x}"
        )));
    }
    if first % w != 0 || last % w != 0 || end % w != 0 {
        return Ok(Err(format!(
            "its bounds decode to addresses that are not pointer aligned: _first {first:#x}, _last {last:#x}, _end {end:#x}"
        )));
    }
    if first == 0 && end != 0 {
        return Ok(Err(format!(
            "its _first decodes to null and its _end to {end:#x}"
        )));
    }
    let table_end = table_va.saturating_add(3 * w);
    if first < table_end && table_va < end {
        return Ok(Err(format!(
            "its array {first:#x}..{end:#x} overlaps the table itself at {table_va:#x}"
        )));
    }
    let count = (last - first) / w;
    let cap = run.ceilings.onexit_entries;
    if count > cap {
        run.diagnostics.push(Refusal::degraded(
            "data map ceiling",
            format!(
                "the onexit table at {table_va:#x} declares {count} entries, and the dump door decodes at most {cap} (MAX_ONEXIT_ENTRIES): the entries past it are not read"
            ),
            DATA_MAP_CEILING,
        ));
        run.partial.push(PartialReason::Ceiling {
            limit: "MAX_ONEXIT_ENTRIES",
            cap,
            reached: count,
        });
    }
    let mut functions = Vec::new();
    for i in 0..count.min(cap) {
        run.tick()?;
        let Some(va) = i.checked_mul(w).and_then(|d| first.checked_add(d)) else {
            return Ok(Err(format!(
                "its entry {i} does not fit in the address space"
            )));
        };
        let Some(word) = read_word(run, va) else {
            return Ok(Err(format!("its entry {i}, at {va:#x}, is not captured")));
        };
        let function = decode(word, cookie, width);
        let held = function
            .checked_sub(run.base)
            .and_then(|rva| u32::try_from(rva).ok())
            .and_then(|rva| Some((rva, entries.holds(rva, run.facts)?)));
        match held {
            Some(entry) => functions.push(entry),
            None => {
                return Ok(Err(format!(
                    "its entry {i} decodes to {function:#x}, which is no function entry of the module: not a start the function map gives, no function a static `atexit` registration names, not in an executable section"
                )));
            }
        }
    }
    Ok(Ok(Decoded {
        key_module,
        functions,
    }))
}

/// A decoded table's registrations and its item.
fn record(
    map: &mut DataMap,
    table: u32,
    site: u64,
    atexit: bool,
    decoded: Decoded,
    run: &mut Run<'_, '_, '_>,
) {
    let table_va = run.base.saturating_add(u64::from(table));
    let step = |slot: Option<u32>, function: Option<u64>| ProofStep::AtexitDecodedEntry {
        site,
        table: table_va,
        key_module: decoded.key_module,
        slot,
        function,
    };
    if atexit {
        let destroys: BTreeMap<u32, Option<u32>> = map
            .atexit
            .iter()
            .filter(|r| matches!(r.source, AtexitSource::Static { .. }))
            .map(|r| (r.function, r.destroys))
            .collect();
        for (slot, &(function, evidence)) in decoded.functions.iter().enumerate() {
            let slot = u32::try_from(slot).unwrap_or(u32::MAX);
            map.atexit.push(AtexitRegistration {
                function,
                source: AtexitSource::DumpTable { slot, table },
                destroys: destroys.get(&function).copied().flatten(),
                tier: match evidence {
                    Evidence::Function => run.observed(1),
                    Evidence::Executable => Tier::Candidate,
                },
                proofs: vec![step(
                    Some(slot),
                    Some(run.base.saturating_add(u64::from(function))),
                )],
            });
        }
    }
    // The table's own item, made of the unknown items that cover it.
    let w = u32::from(run.facts.width);
    let Some(table_end) = w.checked_mul(3).and_then(|n| table.checked_add(n)) else {
        return;
    };
    let tier = if decoded
        .functions
        .iter()
        .all(|(_, evidence)| *evidence == Evidence::Function)
    {
        run.observed(decoded.functions.len() as u64)
    } else {
        Tier::Candidate
    };
    make_table_item(map, table, table_end, tier, step(None, None), run);
}

/// Replace the top-level unknown items that cover `[table, table_end)`,
/// contiguously, by the parts of them before and after it and the table's
/// own item between; nothing changes where an item there is not unknown, the
/// items leave a gap, or a child crosses the table's edge.
fn make_table_item(
    map: &mut DataMap,
    table: u32,
    table_end: u32,
    tier: Tier,
    proof: ProofStep,
    run: &mut Run<'_, '_, '_>,
) {
    let first = map.items.partition_point(|i| i.end <= table);
    let last = map.items.partition_point(|i| i.start < table_end);
    let Some(span) = map.items.get(first..last) else {
        return;
    };
    let crosses = |item: &DataItem| {
        item.children.iter().any(|c| {
            (c.start < table && c.end > table) || (c.start < table_end && c.end > table_end)
        })
    };
    let (Some(head), Some(tail)) = (span.first(), span.last()) else {
        return;
    };
    if head.start > table
        || tail.end < table_end
        || span.windows(2).any(|pair| pair[0].end != pair[1].start)
        || span.iter().any(|i| {
            !matches!(i.kind, ItemKind::Unknown { .. }) || !i.contested.is_empty() || crosses(i)
        })
    {
        return;
    }
    let value = head.value;
    let removed: Vec<DataItem> = map.items.drain(first..last).collect();
    let mut before = None;
    let mut after = None;
    let mut inside = Vec::new();
    for item in removed {
        let (b, i, a) = cut(item, table, table_end);
        if b.is_some() {
            before = b;
        }
        if a.is_some() {
            after = a;
        }
        inside.extend(i);
    }
    let children = match inside.as_slice() {
        [one] if one.start == table && one.end == table_end => {
            inside.pop().map(|one| one.children).unwrap_or_default()
        }
        _ => inside,
    };
    let mut item = DataItem {
        start: table,
        end: table_end,
        extent: super::ItemExtent::Stated,
        kind: ItemKind::Global {
            ty: GlobalType::OnexitTable,
        },
        name: None,
        tier,
        proofs: vec![proof],
        repeated_proofs: Vec::new(),
        contested: Vec::new(),
        children,
        value,
        current: None,
    };
    value_of(&mut item, run);
    for (at, piece) in (first..).zip([before, Some(item), after].into_iter().flatten()) {
        map.items.insert(at, piece);
    }
}

/// An unknown item cut at `[lo, hi)`: the part before, the part inside, the
/// part after, each with the children that lie in it (none crosses an
/// edge). A part keeps the item's kind where it starts where the item does,
/// else it is unknown at the width of its first child there, or not
/// accessed.
fn cut(item: DataItem, lo: u32, hi: u32) -> (Option<DataItem>, Option<DataItem>, Option<DataItem>) {
    let DataItem {
        start,
        end,
        extent,
        kind,
        children,
        value,
        tier,
        ..
    } = item;
    let mut parts: [Vec<DataItem>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for child in children {
        let index = if child.end <= lo {
            0
        } else if child.start >= hi {
            2
        } else {
            1
        };
        parts[index].push(child);
    }
    let [before, inside, after] = parts;
    let piece = |s: u32, e: u32, children: Vec<DataItem>| -> Option<DataItem> {
        if s >= e {
            return None;
        }
        let kind = if s == start {
            kind.clone()
        } else {
            ItemKind::Unknown {
                width: children
                    .first()
                    .filter(|c| c.start == s)
                    .and_then(|c| match c.kind {
                        ItemKind::Unknown { width } => Some(width),
                        _ => None,
                    })
                    .unwrap_or(Width::NotAccessed),
            }
        };
        Some(DataItem {
            start: s,
            end: e,
            extent,
            kind,
            name: None,
            tier: tier.clone(),
            proofs: Vec::new(),
            repeated_proofs: Vec::new(),
            contested: Vec::new(),
            children,
            value,
            current: None,
        })
    };
    (
        piece(start, end.min(lo), before),
        piece(start.max(lo), end.min(hi), inside),
        piece(start.max(hi), end, after),
    )
}

#[cfg(test)]
#[path = "dump_cookie_tests.rs"]
mod cookie_tests;
