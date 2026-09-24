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
//! # What the caller vouches for
//!
//! A table handed in through a `with_*` method is used as given: it is not
//! compared with the image. It must be what the matching reader returned for
//! **this** image — [`crate::pe_exception::read_pe_exception_directory_typed`],
//! [`crate::pe_exports::read_pe_exports_typed`],
//! [`crate::pe_imports::read_pe_imports_with_notes_typed`] — or the answers are
//! about the table that was handed in, not about the image.
//!
//! # What is not in it
//!
//! The Guard CF function table, the TLS directory and the load config the
//! pointer-table pass reads are still read inside that pass, once per call:
//! none of the other readers here reads them, so there is no second read to
//! share, and the pass reads the Guard table twice in two different ways
//! (the reader for its address-taken set, a raw walk for its function starts)
//! whose merge would change what it finds. `FunctionMap`'s builder reads
//! `.pdata`, the exports and the imports itself and then calls
//! [`crate::pe_seeds::cxx_seeds`], which reads `.pdata` again; it does not
//! take a [`ParsedImage`] yet (task R1 did not touch `function_map`).

use std::borrow::Cow;
use std::sync::OnceLock;

use crate::pe_exception::{PeExceptionError, PeRuntimeFunction, read_pe_exception_directory_typed};
use crate::pe_exports::{PeExport, PeExportsError, read_pe_exports_typed};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportNote, PeImport, PeImportsError, read_pe_imports_with_notes_typed};

/// The imports as [`read_pe_imports_with_notes_typed`] lists them, with its
/// notes.
type Imports<'a> = (Cow<'a, [PeImport]>, Cow<'a, [ImportNote]>);

/// One PE image and the directories the seed and pointer-table readers need,
/// each read at most once (module doc).
///
/// Borrows the image; holds each directory's table, or its refusal, once
/// something asked for it. `Send + Sync`: a directory is read at most once
/// even when two threads ask at the same time.
#[derive(Debug)]
pub struct ParsedImage<'a> {
    image: &'a PeImage,
    exception_directory: OnceLock<Result<Cow<'a, [PeRuntimeFunction]>, PeExceptionError>>,
    exports: OnceLock<Result<Cow<'a, [PeExport]>, PeExportsError>>,
    imports: OnceLock<Result<Imports<'a>, PeImportsError>>,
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
        }
    }

    /// This context with the image's exception directory already read by
    /// the caller — what
    /// [`read_pe_exception_directory_typed`] returned for this image (empty
    /// for a PE32 image) — so it is not read again. Takes a borrowed slice or
    /// an owned `Vec`.
    pub fn with_exception_directory(
        mut self,
        functions: impl Into<Cow<'a, [PeRuntimeFunction]>>,
    ) -> Self {
        self.exception_directory = OnceLock::from(Ok(functions.into()));
        self
    }

    /// This context with the image's exports already read by the caller —
    /// what [`read_pe_exports_typed`] returned for this image — so they are
    /// not read again.
    pub fn with_exports(mut self, exports: impl Into<Cow<'a, [PeExport]>>) -> Self {
        self.exports = OnceLock::from(Ok(exports.into()));
        self
    }

    /// This context with the image's imports already read by the caller —
    /// what [`read_pe_imports_with_notes_typed`] returned for this image, the
    /// imports and their notes (a file's notes are empty: a note names a
    /// descriptor the loader overwrote in memory) — so they are not read
    /// again.
    pub fn with_imports(
        mut self,
        imports: impl Into<Cow<'a, [PeImport]>>,
        notes: impl Into<Cow<'a, [ImportNote]>>,
    ) -> Self {
        self.imports = OnceLock::from(Ok((imports.into(), notes.into())));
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

    /// The imports and their notes, as
    /// [`read_pe_imports_with_notes_typed`] reads them (read now if nothing
    /// asked before), or their refusal.
    pub fn imports_with_notes(&self) -> Result<(&[PeImport], &[ImportNote]), &PeImportsError> {
        match self.imports.get_or_init(|| {
            read_pe_imports_with_notes_typed(self.image)
                .map(|(imports, notes)| (Cow::Owned(imports), Cow::Owned(notes)))
        }) {
            Ok((imports, notes)) => Ok((imports, notes)),
            Err(error) => Err(error),
        }
    }
}

/// How many times this thread ran each directory reader over a [`PeImage`]:
/// the count leg of task R1's evidence that a [`ParsedImage`] reads each
/// directory once. Test builds only.
#[cfg(test)]
pub(crate) mod reads {
    use std::cell::Cell;

    thread_local! {
        static EXCEPTION_DIRECTORY: Cell<usize> = const { Cell::new(0) };
        static EXPORTS: Cell<usize> = const { Cell::new(0) };
        static IMPORTS: Cell<usize> = const { Cell::new(0) };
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

    /// `(exception directory, exports, imports)` reads on this thread since
    /// the last call, and the counters back to zero.
    pub(crate) fn take() -> (usize, usize, usize) {
        (
            EXCEPTION_DIRECTORY.with(|c| c.replace(0)),
            EXPORTS.with(|c| c.replace(0)),
            IMPORTS.with(|c| c.replace(0)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parsed_image_is_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<ParsedImage<'static>>();
    }

    /// The count leg (task R1): the three readers over one context read each
    /// directory once, and not at all when the caller handed it in; the three
    /// old doors read `.pdata` three times. `kernelbase.dll` because it has
    /// `.pdata`, C++-free SEH scopes, exports and imports.
    #[test]
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn each_directory_is_read_once_per_context_and_never_when_handed_in() {
        use crate::pe_seeds::{
            cxx_seeds, cxx_seeds_from_parsed, scope_seeds, scope_seeds_from_parsed,
        };
        use crate::pointer_tables::{pointer_tables_from_parsed, pointer_tables_with_diagnostics};

        let path = r"C:\Windows\System32\kernelbase.dll";
        let file = std::fs::read(path).unwrap_or_else(|error| panic!("{path}: {error}"));
        let image = PeImage::load(&file).expect("kernelbase.dll loads");
        let names = |_: u64| None::<String>;

        reads::take();
        scope_seeds(&image, &names).expect("scope seeds");
        cxx_seeds(&image, &names).expect("cxx seeds");
        pointer_tables_with_diagnostics(&image, None, &[]).expect("pointer tables");
        let old = reads::take();
        assert_eq!(
            old,
            (3, 1, 1),
            "the old doors: .pdata three times, exports and imports once (the pointer-table pass)"
        );

        let parsed = ParsedImage::new(&image);
        assert_eq!(reads::take(), (0, 0, 0), "building a context reads nothing");
        scope_seeds_from_parsed(&parsed, &names).expect("scope seeds");
        cxx_seeds_from_parsed(&parsed, &names).expect("cxx seeds");
        pointer_tables_from_parsed(&parsed, None, &[]).expect("pointer tables");
        assert_eq!(
            reads::take(),
            (1, 1, 1),
            "one context: each directory read once across the three readers"
        );

        let functions = read_pe_exception_directory_typed(&image).expect("pdata");
        let exports = read_pe_exports_typed(&image).expect("exports");
        let (imports, notes) = read_pe_imports_with_notes_typed(&image).expect("imports");
        reads::take();
        let handed = ParsedImage::new(&image)
            .with_exception_directory(&functions[..])
            .with_exports(exports)
            .with_imports(imports, notes);
        scope_seeds_from_parsed(&handed, &names).expect("scope seeds");
        cxx_seeds_from_parsed(&handed, &names).expect("cxx seeds");
        pointer_tables_from_parsed(&handed, None, &[]).expect("pointer tables");
        assert_eq!(
            reads::take(),
            (0, 0, 0),
            "every directory handed in: none read inside rdex"
        );
    }

    /// A context whose exception directory is never asked for never reads it.
    #[test]
    #[cfg(windows)]
    fn an_unused_directory_costs_nothing() {
        let path = r"C:\Windows\System32\kernel32.dll";
        let file = std::fs::read(path).unwrap_or_else(|error| panic!("{path}: {error}"));
        let image = PeImage::load(&file).expect("kernel32.dll loads");
        reads::take();
        let parsed = ParsedImage::new(&image);
        let _ = parsed.exports().expect("exports");
        let _ = parsed.exports().expect("exports");
        assert_eq!(reads::take(), (0, 1, 0));
    }
}
