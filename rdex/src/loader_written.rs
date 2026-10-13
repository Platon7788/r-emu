//! The byte ranges of a mapped module that the Windows loader writes after
//! it maps the file (task ARCH-AUDIT-2a0), derived from the image's own
//! directories and tables alone.
//!
//! Red-first: nothing is declared yet, so `tests/loaded_image_host_oracle.rs`
//! names every difference it sees in a read-only section.

use anyhow::Result;

use crate::pe_image::PeImage;

/// What the loader writes at a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum LoaderWrittenKind {}

impl LoaderWrittenKind {
    /// The kind's name in a report.
    pub(crate) fn name(self) -> &'static str {
        match self {}
    }
}

/// One range the loader writes: `len` bytes at `rva`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoaderWritten {
    pub kind: LoaderWrittenKind,
    pub rva: u32,
    pub len: u32,
}

/// Every range of `image` the loader writes after mapping it.
pub(crate) fn loader_written_ranges(_image: &PeImage) -> Result<Vec<LoaderWritten>> {
    Ok(Vec::new())
}

/// [`loader_written_ranges`] as `(kind name, rva, len)`: **a test hook** for
/// the host oracle, `#[doc(hidden)]`, not in `rdex::facts` and not a
/// supported item; a later version may rename or remove it.
#[doc(hidden)]
pub fn loader_written_ranges_for_oracle(image: &PeImage) -> Result<Vec<(&'static str, u32, u32)>> {
    Ok(loader_written_ranges(image)?
        .into_iter()
        .map(|range| (range.kind.name(), range.rva, range.len))
        .collect())
}
