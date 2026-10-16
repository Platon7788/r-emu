//! One image's directories, each read at most once and shared by the readers
//! that need them — VectRE request R1 (their IMG-5), task R1.
//!
//! Before this module [`crate::pe_seeds::scope_seeds`],
//! [`crate::pe_seeds::cxx_seeds`] and
//! [`crate::pointer_tables::pointer_tables_with_diagnostics`] each read the
//! image's exception directory themselves, and the pointer-table pass read the
//! export and import directories too, every call. A caller that opens an image
//! and asks all three read `.pdata` three times, and one that had already read
//! the exports, the imports and `.pdata` for itself (VectRE's `open_pe` does)
//! read each of them again inside rdex. [`ParsedImage`] is the one place those
//! reads now happen: build it once per image, hand it to the `_from_parsed`
//! readers, and each directory is read on first use and then shared — or never
//! read at all, when the caller hands in what it already has
//! ([`ParsedImage::with_exception_directory`], [`ParsedImage::with_exports`],
//! [`ParsedImage::with_imports`]).
//!
//! # Refusals keep their meaning
//!
//! Building a [`ParsedImage`] reads nothing and cannot fail. A directory is
//! read the first time a reader asks for it, and its refusal is kept: every
//! reader that needs that directory gets the same typed error it got before
//! this module existed (a clone of it — the error types are `Clone`), and a
//! reader that does not need it is not affected. So `scope_seeds` still fails
//! on a refused exception directory with the same `PeExceptionError`, and the
//! pointer-table pass still carries on without `.pdata` and says why
//! (`PE0065`), exactly as it did.
//!
//! # What the caller vouches for, and what is checked
//!
//! A table handed in through a `with_*` method must be what the matching
//! reader returned for **this** image —
//! [`crate::pe_exception::read_pe_exception_directory_typed`],
//! [`crate::pe_exports::read_pe_exports_typed`],
//! [`crate::pe_imports::read_pe_imports_with_notes_typed`]. **When that
//! reader refused, hand in nothing** (or, for the exception directory, the
//! refusal itself: [`ParsedImage::with_exception_directory_result`]): the
//! context then reads the directory and fails the readers that need it with
//! the same error. Never hand in an empty table in place of a refusal.
//!
//! The exception table is checked against what the image's headers say its
//! reader would return, without reading the table from the image (fix round
//! 1, review F2; fix round 2, F2-b). Its length must be the declared
//! directory size over 12 (0 for a PE32 image or an absent directory; no
//! table at all for a directory the reader refuses by its size or its
//! bounds); its first and last entries must be the directory's first and
//! last 12 bytes (O(1)); and it must be sorted strictly by `BeginAddress`,
//! as the reader requires (O(n) over the table handed in). A table that
//! fails is **discarded**: the directory is read from the image instead, so
//! the answers are the image's, and the reason is kept in
//! [`ParsedImage::discarded`]. A refusal handed in for an image whose reader
//! cannot refuse (a PE32 image, no directory) is discarded the same way.
//! What the check cannot see: a sorted table of the right length with the
//! right ends and different entries between, or a refusal handed in for a
//! directory the reader would accept. The exports and imports have no cheap
//! check and are used as given.
//!
//! # What is not in it
//!
//! The Guard CF function table, the TLS directory and the load config the
//! pointer-table pass reads are still read inside that pass, once per call:
//! none of the other readers here reads them, so there is no second read to
//! share, and the pass reads the Guard table twice in two different ways
//! (the reader for its address-taken set, a raw walk for its function starts)
//! whose merge would change what it finds.
//!
//! # The function map (task FACADE2)
//!
//! [`crate::function_map::FunctionMap::of_parsed`] builds the map over a
//! context, so the same one serves the three readers above and the map: the
//! map takes the exception directory, the exports, the imports **with their
//! notes** (each a `PE0120` or `PE0121` in the map's diagnostics) and the delay-load
//! imports ([`ParsedImage::with_delay_imports`], with their diagnostics
//! [`ParsedImage::with_delay_imports_and_diagnostics`], [`ParsedImage::delay_imports`],
//! the one directory added for it) from here. Before FACADE2 its builder read
//! `.pdata`, the exports and the imports itself and then called
//! [`crate::pe_seeds::cxx_seeds`], which read `.pdata` a second time.

use std::borrow::Cow;
use std::sync::OnceLock;

use object::pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION;

use crate::diagnostics::Diagnostics;
use crate::pe_exception::{
    PeExceptionError, PeRuntimeFunction, RUNTIME_FUNCTION_SIZE, read_pe_exception_directory_typed,
};
use crate::pe_exports::{PeExport, PeExportsError, read_pe_exports_typed};
use crate::pe_image::PeImage;
use crate::pe_imports::{
    ImportNote, PeImport, PeImportsError, imports_diagnostics,
    read_pe_delay_imports_with_diagnostics, read_pe_imports_with_notes_and_tainted,
};

/// The imports as [`crate::pe_imports::read_pe_imports_with_notes_typed`]
/// lists them, with its notes, and the `PE0016` entries of the walk's reads
/// from a zeroed tail (empty for a table handed in: task FACADE2).
type Imports<'a> = (Cow<'a, [PeImport]>, Cow<'a, [ImportNote]>, Diagnostics);

/// The delay-load imports as
/// [`crate::pe_imports::read_pe_delay_imports_with_diagnostics`] lists them,
/// with what it reports (empty for a table handed in; task R38.2).
type DelayImports<'a> = (Cow<'a, [PeImport]>, Diagnostics);

/// One PE image and the directories the seed and pointer-table readers and
/// the function map need, each read at most once (module doc).
///
/// Borrows the image; holds each directory's table, or its refusal, once
/// something asked for it. `Send + Sync`: a directory is read at most once
/// even when two threads ask at the same time.
///
/// It borrows the image, so it cannot live in the struct that owns that
/// image. To share tables across calls, keep them (read by the `_typed`
/// readers) beside the image and build a `ParsedImage` per call, handing
/// them in as borrowed slices: that costs nothing but the check (module doc).
/// `Clone` copies whatever has been read (a borrowed table stays borrowed).
#[derive(Debug, Clone)]
pub struct ParsedImage<'a> {
    image: &'a PeImage,
    exception_directory: OnceLock<Result<Cow<'a, [PeRuntimeFunction]>, PeExceptionError>>,
    exports: OnceLock<Result<Cow<'a, [PeExport]>, PeExportsError>>,
    imports: OnceLock<Result<Imports<'a>, PeImportsError>>,
    delay_imports: OnceLock<Result<DelayImports<'a>, PeImportsError>>,
    discarded: Vec<String>,
}

impl<'a> ParsedImage<'a> {
    /// The context for `image`, with nothing read yet: each directory is read
    /// the first time a reader asks for it.
    pub fn new(image: &'a PeImage) -> Self {
        ParsedImage {
            image,
            exception_directory: OnceLock::new(),
            exports: OnceLock::new(),
            imports: OnceLock::new(),
            delay_imports: OnceLock::new(),
            discarded: Vec::new(),
        }
    }

    /// This context with the image's exception directory already read by
    /// the caller — what [`read_pe_exception_directory_typed`] returned
    /// **`Ok`** for this image (empty for a PE32 image) — so it is not read
    /// again. Takes a borrowed slice or an owned `Vec`. **On `Err`, do not
    /// call this**: leave the directory unset, or hand the refusal in with
    /// [`ParsedImage::with_exception_directory_result`]. An empty table in
    /// place of a refusal would turn today's error into an empty answer; the
    /// check below discards one whatever the refusal was (every refusal
    /// is of a directory declaring at least one entry, or of one the check
    /// itself finds refused), but do not rely on that.
    ///
    /// Checked against the image's headers and for sortedness (module
    /// doc): a table that cannot be this image's is discarded, the directory
    /// is read from the image when a reader asks, and
    /// [`ParsedImage::discarded`] says why.
    pub fn with_exception_directory(
        mut self,
        functions: impl Into<Cow<'a, [PeRuntimeFunction]>>,
    ) -> Self {
        let functions = functions.into();
        match not_this_images_table(self.image, &functions) {
            Some(why) => {
                self.exception_directory = OnceLock::new();
                self.discarded.push(format!(
                    "the exception table handed in ({} entries) was discarded and the image's own is read instead: {why}",
                    functions.len()
                ));
            }
            None => self.exception_directory = OnceLock::from(Ok(functions)),
        }
        self
    }

    /// This context with what [`read_pe_exception_directory_typed`]
    /// returned for this image, **refusal included**, so a caller that kept
    /// the typed result hands it in whole:
    /// `.with_exception_directory_result(pdata.as_deref())` for a
    /// `pdata: Result<Vec<PeRuntimeFunction>, PeExceptionError>`. The
    /// argument has the shape [`ParsedImage::exception_directory`] returns,
    /// so one context's answer hands in to another. `Ok` is
    /// [`ParsedImage::with_exception_directory`], checked the same way.
    /// `Err` is kept as the directory's refusal (a clone): every reader that
    /// needs the directory fails with it exactly as if the context had read
    /// it — unless this image's reader cannot refuse (a PE32 image, no
    /// directory), when it is discarded as another image's.
    pub fn with_exception_directory_result(
        mut self,
        read: Result<&'a [PeRuntimeFunction], &PeExceptionError>,
    ) -> Self {
        match read {
            Ok(functions) => self.with_exception_directory(functions),
            Err(error) => {
                if !self.image.is_64_bit()
                    || self
                        .image
                        .data_directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION)
                        .is_none()
                {
                    self.exception_directory = OnceLock::new();
                    self.discarded.push(format!(
                        "the exception-directory refusal handed in was discarded and the image's own table is read instead: this image's reader cannot refuse (a PE32 image, or no exception directory), so the refusal is another image's: {error}"
                    ));
                } else {
                    self.exception_directory = OnceLock::from(Err(error.clone()));
                }
                self
            }
        }
    }

    /// Why each table handed in was discarded (the check in the module
    /// doc), one sentence each; empty when every one was taken.
    pub fn discarded(&self) -> &[String] {
        &self.discarded
    }

    /// This context with the image's exports already read by the caller —
    /// what [`read_pe_exports_typed`] returned **`Ok`** for this image — so
    /// they are not read again. On `Err`, do not call this: leave them
    /// unset, and the context reads them and gives the same refusal. Not
    /// checked against the image.
    pub fn with_exports(mut self, exports: impl Into<Cow<'a, [PeExport]>>) -> Self {
        self.exports = OnceLock::from(Ok(exports.into()));
        self
    }

    /// This context with the image's imports already read by the caller —
    /// what [`crate::pe_imports::read_pe_imports_with_notes_typed`] returned
    /// **`Ok`** for this image, the imports **and** their notes — so they are
    /// not read again. The notes are empty for an image loaded from a file
    /// whose import chain reaches its all-zero terminator,
    /// but not for one whose `source()` is `ImageSource::Mapped` or
    /// `ImageSource::Dump`, where a descriptor the loader overwrote in memory
    /// is a note: hand in both as the reader returned them, or neither — the
    /// function map says each note as a `PE0120`, or as a `PE0121` for the
    /// descriptor the chain ended at (task R38.2; that note is a file's too)
    /// ([`crate::function_map::FunctionMap::of_parsed`]). On `Err`, do not
    /// call this. Not checked against the image.
    ///
    /// One thing a table handed in does not carry: over an image loaded
    /// under `TruncatedFilePolicy::MapWhatIsThere`, the `PE0016` entries of
    /// the import walk's reads from a zeroed tail
    /// ([`crate::pe_imports::read_pe_imports_with_diagnostics`] has them, the
    /// `_with_notes` reader does not). A context that reads the imports
    /// itself keeps them.
    pub fn with_imports(
        mut self,
        imports: impl Into<Cow<'a, [PeImport]>>,
        notes: impl Into<Cow<'a, [ImportNote]>>,
    ) -> Self {
        self.imports = OnceLock::from(Ok((imports.into(), notes.into(), Diagnostics::new())));
        self
    }

    /// This context with the image's delay-load imports already read by the
    /// caller — what [`crate::pe_imports::read_pe_delay_imports_typed`] returned **`Ok`** for
    /// this image — so they are not read again (task FACADE2). On `Err`, do
    /// not call this: leave them unset, and the context reads them and gives
    /// the same refusal. Not checked against the image.
    ///
    /// The table only: it carries **no diagnostics**, so a delay-load
    /// descriptor the walk left out (`PE0122`, task R38.2) and the `PE0016`
    /// entries of its reads from a zeroed tail are not in the function map
    /// or the data map built over this context. To keep them, hand in what
    /// [`crate::pe_imports::read_pe_delay_imports_with_diagnostics`] returned
    /// through [`with_delay_imports_and_diagnostics`](Self::with_delay_imports_and_diagnostics).
    pub fn with_delay_imports(mut self, delay_imports: impl Into<Cow<'a, [PeImport]>>) -> Self {
        self.delay_imports = OnceLock::from(Ok((delay_imports.into(), Diagnostics::new())));
        self
    }

    /// [`with_delay_imports`](Self::with_delay_imports) with what the reader
    /// reported for the table — the pair
    /// [`crate::pe_imports::read_pe_delay_imports_with_diagnostics`] returned
    /// **`Ok`** for this image (task R38 fix round 1, review I1): a `PE0122`
    /// per descriptor the walk left out, then the `PE0016` entries. The
    /// function map and the data map built over this context say them as
    /// they say a table the context read itself. Not checked against the
    /// image.
    pub fn with_delay_imports_and_diagnostics(
        mut self,
        delay_imports: impl Into<Cow<'a, [PeImport]>>,
        diagnostics: Diagnostics,
    ) -> Self {
        self.delay_imports = OnceLock::from(Ok((delay_imports.into(), diagnostics)));
        self
    }

    /// The image.
    pub fn image(&self) -> &'a PeImage {
        self.image
    }

    /// The exception directory, as
    /// [`read_pe_exception_directory_typed`] reads it (read now if nothing
    /// asked before), or its refusal.
    pub fn exception_directory(&self) -> Result<&[PeRuntimeFunction], &PeExceptionError> {
        match self
            .exception_directory
            .get_or_init(|| read_pe_exception_directory_typed(self.image).map(Cow::Owned))
        {
            Ok(functions) => Ok(functions),
            Err(error) => Err(error),
        }
    }

    /// The exports, as [`read_pe_exports_typed`] reads them (read now if
    /// nothing asked before), or their refusal.
    pub fn exports(&self) -> Result<&[PeExport], &PeExportsError> {
        match self
            .exports
            .get_or_init(|| read_pe_exports_typed(self.image).map(Cow::Owned))
        {
            Ok(exports) => Ok(exports),
            Err(error) => Err(error),
        }
    }

    /// The import walk, read now if nothing asked before.
    fn import_walk(&self) -> &Result<Imports<'a>, PeImportsError> {
        self.imports.get_or_init(|| {
            read_pe_imports_with_notes_and_tainted(self.image)
                .map(|(imports, notes, tainted)| (Cow::Owned(imports), Cow::Owned(notes), tainted))
        })
    }

    /// The imports and their notes, as
    /// [`crate::pe_imports::read_pe_imports_with_notes_typed`] reads them
    /// (read now if nothing asked before), or their refusal.
    pub fn imports_with_notes(&self) -> Result<(&[PeImport], &[ImportNote]), &PeImportsError> {
        match self.import_walk() {
            Ok((imports, notes, _)) => Ok((imports, notes)),
            Err(error) => Err(error),
        }
    }

    /// The imports and what
    /// [`crate::pe_imports::read_pe_imports_with_diagnostics`] reports for
    /// them — a `PE0120` or `PE0121` per note, then the `PE0016` entries this context
    /// read itself (none for a table handed in) — or their refusal.
    pub(crate) fn imports_with_diagnostics(
        &self,
    ) -> Result<(&[PeImport], Diagnostics), &PeImportsError> {
        match self.import_walk() {
            Ok((imports, notes, tainted)) => {
                Ok((imports, imports_diagnostics(notes, tainted.clone())))
            }
            Err(error) => Err(error),
        }
    }

    /// The delay-load imports, as [`crate::pe_imports::read_pe_delay_imports_typed`] reads them
    /// (read now if nothing asked before), or their refusal (task FACADE2).
    pub fn delay_imports(&self) -> Result<&[PeImport], &PeImportsError> {
        self.delay_imports_with_diagnostics()
            .map(|(imports, _)| imports)
    }

    /// The delay-load imports and what
    /// [`read_pe_delay_imports_with_diagnostics`] reports for them — a
    /// `PE0122` per descriptor left out (task R38.2), then the `PE0016`
    /// entries; none for a table handed in — or their refusal.
    pub(crate) fn delay_imports_with_diagnostics(
        &self,
    ) -> Result<(&[PeImport], &Diagnostics), &PeImportsError> {
        match self.delay_imports.get_or_init(|| {
            read_pe_delay_imports_with_diagnostics(self.image)
                .map(|(imports, found)| (Cow::Owned(imports), found))
        }) {
            Ok((imports, found)) => Ok((imports, found)),
            Err(error) => Err(error),
        }
    }
}

/// Why `functions` cannot be what [`read_pe_exception_directory_typed`]
/// returns for `image`, from the headers, at most 24 bytes of the directory
/// and one pass over `functions` (module doc), or `None` when it may be.
fn not_this_images_table(image: &PeImage, functions: &[PeRuntimeFunction]) -> Option<String> {
    let declared = if image.is_64_bit() {
        image.data_directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION)
    } else {
        None
    };
    let Some((rva, size)) = declared else {
        return (!functions.is_empty()).then(|| {
            "this image has no exception table to read (a PE32 image, or no exception directory), so its reader answers an empty one".to_string()
        });
    };
    if !(size as usize).is_multiple_of(RUNTIME_FUNCTION_SIZE) {
        return Some(format!(
            "the image's exception directory is {size:#x} bytes, not a whole number of 12-byte entries, so its reader refuses it and no table is its answer"
        ));
    }
    let bytes = image.image();
    if rva
        .checked_add(size)
        .is_none_or(|end| end as usize > bytes.len())
    {
        return Some(format!(
            "the image's exception directory ({rva:#x}, {size:#x} bytes) does not lie inside the image, so its reader refuses it and no table is its answer"
        ));
    }
    let len = size as usize / RUNTIME_FUNCTION_SIZE;
    if functions.len() != len {
        return Some(format!(
            "the image's exception directory declares {len} entries"
        ));
    }
    let entry = |index: usize| {
        let at = rva as usize + index * RUNTIME_FUNCTION_SIZE;
        bytes
            .read_array::<RUNTIME_FUNCTION_SIZE>(at)
            .map(|entry| PeRuntimeFunction::from_bytes(&entry))
    };
    if len > 0 {
        for index in [0, len - 1] {
            if entry(index).as_ref() != functions.get(index) {
                return Some(format!(
                    "its entry {index} is not the image's (the first and last entries are compared)"
                ));
            }
        }
    }
    // The reader refuses a table whose `BeginAddress`es are not strictly
    // ascending, and every lookup binary-searches on it, so a handed-in one
    // must be too (fix round 2, re-review F2-b). O(n), no read of the image.
    if let Some(index) =
        (1..functions.len()).find(|&index| functions[index].begin <= functions[index - 1].begin)
    {
        return Some(format!(
            "it is not sorted by BeginAddress (entry {index} begins at {:#x}, not after entry {}'s {:#x}), which the image's reader refuses and every lookup assumes",
            functions[index].begin,
            index - 1,
            functions[index - 1].begin
        ));
    }
    None
}

/// How many times this thread ran each directory reader over a [`PeImage`]:
/// the count leg of task R1's evidence that a [`ParsedImage`] reads each
/// directory once, and of task FACADE2's that the function map built over one
/// reads nothing again. Test builds only.
#[cfg(test)]
pub(crate) mod reads {
    use std::cell::Cell;

    thread_local! {
        static EXCEPTION_DIRECTORY: Cell<usize> = const { Cell::new(0) };
        static EXPORTS: Cell<usize> = const { Cell::new(0) };
        static IMPORTS: Cell<usize> = const { Cell::new(0) };
        static DELAY_IMPORTS: Cell<usize> = const { Cell::new(0) };
    }

    fn bump(counter: &'static std::thread::LocalKey<Cell<usize>>) {
        counter.with(|count| count.set(count.get() + 1));
    }

    /// The exception directory was read.
    pub(crate) fn exception_directory() {
        bump(&EXCEPTION_DIRECTORY);
    }

    /// The export directory was read.
    pub(crate) fn exports() {
        bump(&EXPORTS);
    }

    /// The import directory was read.
    pub(crate) fn imports() {
        bump(&IMPORTS);
    }

    /// The delay-load import directory was read (task FACADE2).
    pub(crate) fn delay_imports() {
        bump(&DELAY_IMPORTS);
    }

    /// `(exception directory, exports, imports)` reads on this thread since
    /// the last call, and every counter back to zero.
    pub(crate) fn take() -> (usize, usize, usize) {
        let (pdata, exports, imports, _) = take_all();
        (pdata, exports, imports)
    }

    /// `(exception directory, exports, imports, delay-load imports)` reads on
    /// this thread since the last call, and every counter back to zero.
    pub(crate) fn take_all() -> (usize, usize, usize, usize) {
        (
            EXCEPTION_DIRECTORY.with(|c| c.replace(0)),
            EXPORTS.with(|c| c.replace(0)),
            IMPORTS.with(|c| c.replace(0)),
            DELAY_IMPORTS.with(|c| c.replace(0)),
        )
    }
}

/// The byte-level PE builder the integration tests use, borrowed so the count
/// leg runs on a crate-built image on every host (fix round 1, review F7), and
/// shared with the function map's parsed-image tests (task FACADE2).
#[cfg(test)]
#[path = "../tests/pe_fixture/mod.rs"]
#[allow(dead_code, unused_imports, clippy::all)]
pub(crate) mod pe_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_imports::read_pe_imports_with_notes_typed;
    use crate::pe_seeds::{cxx_seeds, cxx_seeds_from_parsed, scope_seeds, scope_seeds_from_parsed};
    use crate::pointer_tables::{pointer_tables_from_parsed, pointer_tables_with_diagnostics};

    #[test]
    fn a_parsed_image_is_send_sync_and_clone() {
        fn check<T: Send + Sync + Clone>() {}
        check::<ParsedImage<'static>>();
    }

    /// An x64 image with every directory the context holds: `.pdata` (one
    /// function whose `UNWIND_INFO` names `__C_specific_handler` through an
    /// import thunk, with a one-record scope table), an import directory
    /// and an export directory.
    fn fixture_image() -> Vec<u8> {
        use pe_fixture::*;
        let imports = build_import_blob(
            RDATA_RVA,
            8,
            &[Library::new(
                "ntdll.dll",
                &[Wanted::Name("__C_specific_handler")],
            )],
        );
        let thunk_rva = TEXT_RVA + 0x200;
        let mut code = vec![0xC3u8; 0x300];
        let disp = i64::from(imports.slot_of("__C_specific_handler")) - i64::from(thunk_rva + 6);
        let at = (thunk_rva - TEXT_RVA) as usize;
        code[at..at + 2].copy_from_slice(&[0xFF, 0x25]);
        code[at + 2..at + 6].copy_from_slice(&(disp as i32).to_le_bytes());
        let exports = build_export_blob(
            DATA_RVA,
            "fixture.dll",
            1,
            &[(Some("Exported"), Exported::Rva(TEXT_RVA + 0x40))],
        );
        let mut data = exports.bytes.clone();
        let info_rva = DATA_RVA + 0x200;
        data.resize(0x300, 0);
        let mut info = vec![(3 << 3) | 1, 0, 0, 0];
        info.extend_from_slice(&thunk_rva.to_le_bytes());
        info.extend_from_slice(&1u32.to_le_bytes());
        for field in [TEXT_RVA, TEXT_RVA + 0x10, TEXT_RVA + 0x100, TEXT_RVA + 0x08] {
            info.extend_from_slice(&field.to_le_bytes());
        }
        let at = (info_rva - DATA_RVA) as usize;
        data[at..at + info.len()].copy_from_slice(&info);
        Fixture::x64()
            .section(Section::text(code))
            .imports(&imports)
            .section(Section::data(data))
            .directory(
                DIRECTORY_EXPORT,
                exports.directory_rva,
                exports.directory_size,
            )
            .exception_directory(
                PDATA_RVA,
                &build_exception_blob(&[(TEXT_RVA, TEXT_RVA + 0x30, info_rva)]),
            )
            .build()
    }

    /// The count leg over `image`: the three old doors read `.pdata` three
    /// times, one context once, a context with every directory handed in
    /// never. Returns the old doors' count.
    fn count_reads(image: &PeImage) {
        let names = |_: u64| None::<String>;
        reads::take();
        scope_seeds(image, &names).expect("scope seeds");
        cxx_seeds(image, &names).expect("cxx seeds");
        pointer_tables_with_diagnostics(image, None, &[]).expect("pointer tables");
        assert_eq!(
            reads::take(),
            (3, 1, 1),
            "the old doors: .pdata three times, exports and imports once (the pointer-table pass)"
        );

        let parsed = ParsedImage::new(image);
        assert_eq!(reads::take(), (0, 0, 0), "building a context reads nothing");
        scope_seeds_from_parsed(&parsed, &names).expect("scope seeds");
        cxx_seeds_from_parsed(&parsed, &names).expect("cxx seeds");
        pointer_tables_from_parsed(&parsed, None, &[]).expect("pointer tables");
        assert_eq!(
            reads::take(),
            (1, 1, 1),
            "one context: each directory read once across the three readers"
        );

        let functions = read_pe_exception_directory_typed(image).expect("pdata");
        let exports = read_pe_exports_typed(image).expect("exports");
        let (imports, notes) = read_pe_imports_with_notes_typed(image).expect("imports");
        reads::take();
        let handed = ParsedImage::new(image)
            .with_exception_directory(&functions[..])
            .with_exports(exports)
            .with_imports(imports, notes);
        assert!(handed.discarded().is_empty(), "{:?}", handed.discarded());
        scope_seeds_from_parsed(&handed, &names).expect("scope seeds");
        cxx_seeds_from_parsed(&handed, &names).expect("cxx seeds");
        pointer_tables_from_parsed(&handed, None, &[]).expect("pointer tables");
        assert_eq!(
            reads::take(),
            (0, 0, 0),
            "every directory handed in: none read inside rdex"
        );
    }

    /// The count leg (task R1) on a crate-built image, every host.
    #[test]
    fn each_directory_is_read_once_per_context_and_never_when_handed_in() {
        let file = fixture_image();
        let image = PeImage::load(&file).expect("the fixture loads");
        assert_eq!(
            read_pe_exception_directory_typed(&image).map(|t| t.len()),
            Ok(1)
        );
        assert_eq!(read_pe_exports_typed(&image).map(|e| e.len()), Ok(1));
        assert_eq!(
            read_pe_imports_with_notes_typed(&image).map(|(i, _)| i.len()),
            Ok(1)
        );
        count_reads(&image);
    }

    /// The same leg on a shipped image, the realistic one (second leg).
    #[test]
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn each_directory_is_read_once_per_context_on_kernelbase() {
        let path = r"C:\Windows\System32\kernelbase.dll";
        let file = std::fs::read(path).unwrap_or_else(|error| panic!("{path}: {error}"));
        let image = PeImage::load(&file).expect("kernelbase.dll loads");
        count_reads(&image);
    }

    /// A context whose exception directory is never asked for never reads it.
    #[test]
    fn an_unused_directory_costs_nothing() {
        let file = fixture_image();
        let image = PeImage::load(&file).expect("the fixture loads");
        reads::take();
        let parsed = ParsedImage::new(&image);
        let _ = parsed.exports().expect("exports");
        let _ = parsed.exports().expect("exports");
        assert_eq!(reads::take(), (0, 1, 0));
    }

    /// Review F2: a table that is not this image's is discarded — the
    /// directory is read from the image — and a refusal handed in is kept.
    #[test]
    fn a_handed_in_table_that_is_not_the_image_s_is_discarded() {
        let file = fixture_image();
        let image = PeImage::load(&file).expect("the fixture loads");
        let own = read_pe_exception_directory_typed(&image).expect("pdata");

        // Empty, in place of the one entry the headers declare.
        let parsed = ParsedImage::new(&image).with_exception_directory(Vec::new());
        assert_eq!(parsed.discarded().len(), 1, "{:?}", parsed.discarded());
        assert!(parsed.discarded()[0].contains("declares 1 entries"));
        reads::take();
        assert_eq!(parsed.exception_directory(), Ok(&own[..]));
        assert_eq!(reads::take(), (1, 0, 0), "the image's own is read");

        // The right length, another image's entry.
        let mut other = own.clone();
        other[0].end += 1;
        let parsed = ParsedImage::new(&image).with_exception_directory(other);
        assert_eq!(parsed.discarded().len(), 1, "{:?}", parsed.discarded());
        assert!(parsed.discarded()[0].contains("entry 0 is not the image's"));
        assert_eq!(parsed.exception_directory(), Ok(&own[..]));

        // Its own table is taken, and so is its own refusal-free answer.
        let parsed = ParsedImage::new(&image).with_exception_directory_result(Ok(&own[..]));
        assert!(parsed.discarded().is_empty());
        reads::take();
        assert_eq!(parsed.exception_directory(), Ok(&own[..]));
        assert_eq!(reads::take(), (0, 0, 0));

        // A refusal handed in is the directory's refusal.
        let refusal = PeExceptionError::NotSorted {
            rva: 1,
            first_unsorted: 1,
            begin: 1,
            previous_begin: 2,
        };
        let parsed = ParsedImage::new(&image).with_exception_directory_result(Err(&refusal));
        assert!(parsed.discarded().is_empty());
        assert_eq!(parsed.exception_directory(), Err(&refusal));
        let error = scope_seeds_from_parsed(&parsed, &|_| None).expect_err("the refusal");
        assert_eq!(error.downcast_ref::<PeExceptionError>(), Some(&refusal));
    }

    /// A three-entry image, so its first and last entries are different
    /// indexes (a one-entry table cannot tell the two comparisons apart).
    fn three_entry_image() -> Vec<u8> {
        use pe_fixture::*;
        Fixture::x64()
            .section(Section::text(vec![0xC3; 0x60]))
            .exception_directory(
                PDATA_RVA,
                &build_exception_blob(&[
                    (TEXT_RVA, TEXT_RVA + 0x10, TEXT_RVA),
                    (TEXT_RVA + 0x20, TEXT_RVA + 0x30, TEXT_RVA),
                    (TEXT_RVA + 0x40, TEXT_RVA + 0x50, TEXT_RVA),
                ]),
            )
            .build()
    }

    /// Fix round 3 (controller probe): a table of the right length, sorted,
    /// with the image's last entry but another **first** one — a begin one
    /// past the image's, still below the second entry — is discarded, and
    /// so is one with another **last** entry. Each end is compared on its own.
    #[test]
    fn a_sorted_table_with_either_end_changed_is_discarded() {
        let file = three_entry_image();
        let image = PeImage::load(&file).expect("loads");
        let own = read_pe_exception_directory_typed(&image).expect("sorted, so read");
        for (index, what) in [(0usize, "first"), (2, "last")] {
            let mut changed = own.clone();
            changed[index].begin += 1;
            assert!(
                changed.windows(2).all(|w| w[0].begin < w[1].begin),
                "{what}: the table stays sorted, so only the end comparison can refuse it"
            );
            let parsed = ParsedImage::new(&image).with_exception_directory(changed);
            assert_eq!(
                parsed.discarded().len(),
                1,
                "{what} entry changed: {:?}",
                parsed.discarded()
            );
            assert!(
                parsed.discarded()[0].contains(&format!("its entry {index} is not the image's")),
                "{what}: {}",
                parsed.discarded()[0]
            );
            assert_eq!(parsed.exception_directory(), Ok(&own[..]), "{what}");
        }
        let parsed = ParsedImage::new(&image).with_exception_directory(own.clone());
        assert!(parsed.discarded().is_empty(), "{:?}", parsed.discarded());
    }

    /// Re-review F2-b: a handed-in table of the right length whose first and
    /// last entries are the image's, but whose middle is out of order, is
    /// discarded for its order, and the image's own sorted table is read.
    #[test]
    fn an_unsorted_table_with_the_right_ends_is_discarded() {
        use pe_fixture::*;
        let entries = [
            (TEXT_RVA, TEXT_RVA + 0x10, TEXT_RVA),
            (TEXT_RVA + 0x20, TEXT_RVA + 0x30, TEXT_RVA),
            (TEXT_RVA + 0x40, TEXT_RVA + 0x50, TEXT_RVA),
        ];
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x60]))
            .exception_directory(PDATA_RVA, &build_exception_blob(&entries))
            .build();
        let image = PeImage::load(&file).expect("loads");
        let own = read_pe_exception_directory_typed(&image).expect("sorted, so read");
        let mut unsorted = own.clone();
        unsorted[1].begin = TEXT_RVA.saturating_sub(0x10);
        assert_eq!(
            (unsorted[0], unsorted[2]),
            (own[0], own[2]),
            "the ends agree"
        );
        let parsed = ParsedImage::new(&image).with_exception_directory(unsorted);
        assert_eq!(parsed.discarded().len(), 1, "{:?}", parsed.discarded());
        assert!(
            parsed.discarded()[0].contains("not sorted by BeginAddress (entry 1"),
            "{}",
            parsed.discarded()[0]
        );
        reads::take();
        assert_eq!(parsed.exception_directory(), Ok(&own[..]));
        assert_eq!(reads::take(), (1, 0, 0), "the image's own is read");
    }

    /// Review F2: an image whose reader cannot refuse (no exception
    /// directory) discards a refusal handed in, and a non-empty table too.
    #[test]
    fn an_image_without_pdata_takes_neither_a_refusal_nor_a_table() {
        use pe_fixture::*;
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x10]))
            .build();
        let image = PeImage::load(&file).expect("loads");
        let refusal = PeExceptionError::NotSorted {
            rva: 1,
            first_unsorted: 1,
            begin: 1,
            previous_begin: 2,
        };
        let parsed = ParsedImage::new(&image).with_exception_directory_result(Err(&refusal));
        assert_eq!(parsed.discarded().len(), 1);
        assert_eq!(parsed.exception_directory(), Ok(&[][..]));
        let one = PeRuntimeFunction::from_bytes(&[0; RUNTIME_FUNCTION_SIZE]);
        let parsed = ParsedImage::new(&image).with_exception_directory(vec![one]);
        assert_eq!(parsed.discarded().len(), 1);
        assert_eq!(parsed.exception_directory(), Ok(&[][..]));
        let parsed = ParsedImage::new(&image).with_exception_directory(Vec::new());
        assert!(parsed.discarded().is_empty());
    }
}
