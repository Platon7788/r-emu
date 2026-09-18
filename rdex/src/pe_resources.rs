//! First-class walk of the PE resource directory — the `.rsrc` tree behind
//! `FindResource`, `LoadResource`, `SizeofResource` and `LockResource`.
//!
//! [`read_pe_resources`] reads [`PeImage`]'s mapped bytes (RVA == offset into
//! [`PeImage::image`]) as the three-level tree `IMAGE_DIRECTORY_ENTRY_RESOURCE`
//! points at — type, name, language — and flattens it into one
//! [`PeResource`] per leaf, in the directory's own order. [`find_resource`]
//! answers the one question a guest asks of it, with the language fallback
//! Windows' own loader makes when the language it was asked for is not there.
//!
//! The walk itself is [`walk_resource_directory`], which reads through a
//! caller-supplied byte source rather than a slice, because there are two
//! callers and they read different memories: this module's file-side reader
//! over the mapped image, and the `FindResource` shims in
//! [`crate::winapi::resources`], which walk the same tree in **guest** memory
//! at the module base the guest handed them. One walker, two byte sources,
//! so the shim's answer and the reader's cannot drift — and
//! `tests/pe_resources_host_oracle.rs` compares both with the host's own
//! `FindResourceW`/`LoadResource`/`SizeofResource` on the same DLLs.
//!
//! # The format, in the three places it can lie
//!
//! `IMAGE_RESOURCE_DIRECTORY` is sixteen bytes — characteristics, stamp,
//! version, then `NumberOfNamedEntries` and `NumberOfIdEntries` — followed by
//! that many eight-byte `IMAGE_RESOURCE_DIRECTORY_ENTRY`s. Each entry is two
//! `u32`s, and the high bit of each is a flag: in `Name` it says "the low 31
//! bits are the offset of an `IMAGE_RESOURCE_DIR_STRING_U`" (a `u16` length in
//! characters, then the UTF-16 characters, no terminator) rather than an
//! integer id; in `OffsetToData` it says "the low 31 bits are the offset of a
//! subdirectory" rather than of a sixteen-byte `IMAGE_RESOURCE_DATA_ENTRY`
//! (`OffsetToData`, `Size`, `CodePage`, `Reserved`). Every offset is from the
//! **root** of the directory — except the data entry's own `OffsetToData`,
//! which is an **RVA**. That asymmetry is the first place a reader goes
//! wrong.
//!
//! The second is the tree's shape. The format allows any depth, and Windows
//! only ever walks three levels; a subdirectory where a data entry belongs
//! (a fourth level), or a data entry where a subdirectory belongs, is refused
//! here by name and offset rather than read as whatever the bytes happen to
//! be.
//!
//! The third is a loop. A subdirectory offset is just a number, and a
//! malformed — or hostile — image can point one at its own ancestor. A reader
//! that follows offsets without remembering where it has been never returns.
//! The walk keeps a visited set of directory offsets and refuses the second
//! visit naming the offset; `tests/pe_resources_test.rs` builds that image and
//! requires the refusal.
//!
//! # What an `HRSRC` is
//!
//! Windows' `FindResource` returns the **address of the
//! `IMAGE_RESOURCE_DATA_ENTRY`** — not of the data, and not a handle-table
//! index. `LoadResource` reads that entry's `OffsetToData` and adds the module
//! base, `SizeofResource` reads its `Size`, and `LockResource` returns its
//! argument. [`PeResource::entry_rva`] is that address as an RVA, and the
//! oracle compares the sixteen bytes at `base + entry_rva` in the host's mapped
//! module with what the host's `FindResourceW` returned — so an `entry_rva`
//! off by one entry is red on every DLL, not a plausible number.
//!
//! # The language the guest did not name
//!
//! `FindResourceW` names no language, and Windows substitutes the calling
//! thread's UI language — and, past that, the user's. This environment has
//! neither: the crate refuses to read the host's, for the reason
//! [`crate::winapi`] gives for code pages. [`EMULATED_RESOURCE_LANGUAGES`] is
//! the invented pair, `en-US` twice, documented here; the oracle pins the host
//! thread's UI language and hands [`lookup_resource`] the host's real pair, so
//! what is compared is the fallback **order** as a function of those two
//! languages, which is a property of the loader and not of the machine. See
//! [`language_fallback`] for the order and for how it was measured.

use std::collections::BTreeSet;
use std::fmt;

use anyhow::{Result, bail};
use object::pe;

use crate::pe_image::PeImage;

/// `RT_STRING`: string-table blocks of sixteen strings each.
pub const RT_STRING: u16 = 6;
/// `RT_VERSION`: the `VS_VERSIONINFO` block, id 1 in every shipped DLL.
pub const RT_VERSION: u16 = 16;
/// `RT_MANIFEST`: the side-by-side manifest, id 1 (an EXE) or 2 (a DLL).
pub const RT_MANIFEST: u16 = 24;

/// `MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL)`: the language-neutral entry,
/// and the request that means "the thread's language" when it is asked for.
pub const LANG_NEUTRAL: u16 = 0;
/// `MAKELANGID(LANG_ENGLISH, SUBLANG_NEUTRAL)`: the English entry that is no
/// particular English.
pub const LANG_ENGLISH: u16 = 0x0009;
/// `MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)`, the language every shipped
/// system DLL carries its resources in and the one Windows' own fallback
/// reaches for before settling for whatever is first.
pub const LANG_ENGLISH_US: u16 = 0x0409;
/// The primary-language bits of a `LANGID`.
const PRIMARY_LANGUAGE_MASK: u16 = 0x03ff;

/// The two languages the loader consults, besides the one requested, when it
/// looks for a resource: the calling thread's UI language and the user's
/// default UI language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLanguages {
    /// `GetThreadUILanguage()`: what a neutral request means first.
    pub thread: u16,
    /// `GetUserDefaultUILanguage()`: what it means after that.
    pub user: u16,
}

/// The languages of the emulated thread and user, which `FindResourceW` — the
/// form that names no language — asks for.
///
/// Invented, and `en-US` for both, because that is the one language every
/// shipped system DLL has a resource in, so a guest that asks for its own
/// version block gets the entry Windows would give an English thread on an
/// English machine. The host's languages are deliberately not read: they are
/// properties of the machine the analysis runs on, not of the process being
/// emulated, and a result that changed with the analyst's locale would be a
/// wrong answer with no visible cause. Same argument as
/// `EMULATED_EPOCH_FILETIME`. A caller that wants another pair sets
/// `WinEnvState::resource_languages`.
pub const EMULATED_RESOURCE_LANGUAGES: ResourceLanguages = ResourceLanguages {
    thread: LANG_ENGLISH_US,
    user: LANG_ENGLISH_US,
};

/// The high bit of both `u32`s of an `IMAGE_RESOURCE_DIRECTORY_ENTRY`.
const RESOURCE_HIGH_BIT: u32 = 0x8000_0000;
/// `sizeof(IMAGE_RESOURCE_DIRECTORY)`.
const DIRECTORY_HEADER_SIZE: u32 = 16;
/// `sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY)`.
const DIRECTORY_ENTRY_SIZE: u32 = 8;
/// `sizeof(IMAGE_RESOURCE_DATA_ENTRY)`.
const DATA_ENTRY_SIZE: u32 = 16;
/// The three levels Windows walks: type, name, language.
const LEVELS: u8 = 3;

/// A resource type or name: the integer `MAKEINTRESOURCE` names, or a string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceId {
    /// An integer id — `RT_VERSION`, `MAKEINTRESOURCE(1)`.
    Id(u16),
    /// A string name, as the directory spells it.
    Name(String),
}

impl ResourceId {
    /// The id a guest string names: `"#123"` is `Id(123)`, as `FindResource`
    /// documents, and anything else is the name itself.
    pub fn from_guest_string(text: &str) -> Self {
        match text
            .strip_prefix('#')
            .and_then(|digits| digits.parse().ok())
        {
            Some(id) => ResourceId::Id(id),
            None => ResourceId::Name(text.to_owned()),
        }
    }

    /// Whether this entry of the directory is the one a guest asking for
    /// `requested` gets: ids by value; names by **upper-casing the request
    /// and comparing it with the stored name as stored**.
    ///
    /// That is not case-insensitive, and the difference was measured: the
    /// host finds a type stored as `CUSTOM` when asked for `Custom`, `custom`
    /// or `CuStOm`, and finds a type stored as `Custom` under **no**
    /// spelling at all — `ERROR_RESOURCE_TYPE_NOT_FOUND` for all four. The
    /// loader upper-cases what it is asked (`BaseDllMapResourceIdW`) and
    /// searches for exactly that, which works because every resource
    /// compiler stores names in upper case. A symmetric case-insensitive
    /// match would find a mixed-case name Windows never can, which is the
    /// direction that hands a guest bytes the real process would not have.
    ///
    /// The upper-casing is one character to one, as `RtlUpcaseUnicodeString`
    /// does it; a character whose upper case is longer (`ß`) is left as it is.
    pub fn answers_to(&self, requested: &ResourceId) -> bool {
        match (self, requested) {
            (ResourceId::Id(stored), ResourceId::Id(asked)) => stored == asked,
            (ResourceId::Name(stored), ResourceId::Name(asked)) => {
                let upcased: String = asked
                    .chars()
                    .map(|c| {
                        let mut upper = c.to_uppercase();
                        match (upper.next(), upper.next()) {
                            (Some(single), None) => single,
                            _ => c,
                        }
                    })
                    .collect();
                *stored == upcased
            }
            _ => false,
        }
    }
}

impl fmt::Display for ResourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResourceId::Id(id) => write!(f, "#{id}"),
            ResourceId::Name(name) => write!(f, "{name:?}"),
        }
    }
}

/// One leaf of the resource tree: a (type, name, language) triple and the
/// `IMAGE_RESOURCE_DATA_ENTRY` it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeResource {
    /// The type — the first level of the tree.
    pub kind: ResourceId,
    /// The name — the second level.
    pub name: ResourceId,
    /// The language id — the third level, always an integer.
    pub language: u16,
    /// `IMAGE_RESOURCE_DATA_ENTRY.OffsetToData`: the RVA of the bytes.
    pub data_rva: u32,
    /// `IMAGE_RESOURCE_DATA_ENTRY.Size`, in bytes.
    pub size: u32,
    /// `IMAGE_RESOURCE_DATA_ENTRY.CodePage`.
    pub code_page: u32,
    /// The RVA of the `IMAGE_RESOURCE_DATA_ENTRY` itself — what `FindResource`
    /// returns, as an `HRSRC`, relative to the module base.
    pub entry_rva: u32,
}

/// The `IMAGE_DIRECTORY_ENTRY_RESOURCE` tree of an image, flattened
/// depth-first in the directory's own order.
///
/// An absent directory is an empty `Vec`. A present one that runs past the
/// image, points an entry past its own declared size, nests deeper than the
/// three levels Windows walks, or loops back on itself is an error naming the
/// offset, never a shorter list.
pub fn read_pe_resources(image: &PeImage) -> Result<Vec<PeResource>> {
    let Some((directory_rva, directory_size)) =
        image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_RESOURCE)
    else {
        return Ok(Vec::new());
    };
    let start = directory_rva as usize;
    let end = start.checked_add(directory_size as usize).ok_or_else(|| {
        anyhow::anyhow!(
            "resource directory size {directory_size:#x} at RVA {directory_rva:#x} overflows"
        )
    })?;
    let bytes = image.image();
    if end > bytes.len() {
        bail!(
            "resource directory at RVA {directory_rva:#x} size {directory_size:#x} runs past the mapped image ({} bytes)",
            bytes.len()
        );
    }
    let directory = &bytes[start..end];
    let resources = walk_resource_directory(directory_rva, directory_size, &mut |rva, buffer| {
        // The walker has already checked that `[rva, rva + len)` lies inside
        // the directory, so the subtraction and the slice cannot fail.
        let at = (rva - directory_rva) as usize;
        buffer.copy_from_slice(&directory[at..at + buffer.len()]);
        Ok(())
    })?;
    // A data entry's bytes are what a caller slices the image with, so an
    // entry whose data runs past the image is refused here rather than
    // returned for the slice to panic on.
    for resource in &resources {
        let data_end = u64::from(resource.data_rva) + u64::from(resource.size);
        if data_end > bytes.len() as u64 {
            bail!(
                "the resource {} / {} / language {:#06x} has its IMAGE_RESOURCE_DATA_ENTRY at RVA {:#x} pointing at {} bytes of data at RVA {:#x}, which runs past the mapped image ({} bytes)",
                resource.kind,
                resource.name,
                resource.language,
                resource.entry_rva,
                resource.size,
                resource.data_rva,
                bytes.len()
            );
        }
    }
    Ok(resources)
}

/// Walk the resource directory at `directory_rva`, `directory_size` bytes
/// long, reading through `read` — which is handed an RVA and a buffer to fill,
/// and is only ever asked for ranges inside the directory.
///
/// This is the one walker behind both [`read_pe_resources`] (the mapped
/// image) and the `FindResource` shims (guest memory). Every offset the tree
/// names is checked against `directory_size` **before** it is read, so `read`
/// never sees a range the directory did not declare; a directory offset seen
/// twice is a loop and is refused naming it.
pub fn walk_resource_directory(
    directory_rva: u32,
    directory_size: u32,
    read: &mut dyn FnMut(u32, &mut [u8]) -> Result<()>,
) -> Result<Vec<PeResource>> {
    // Every RVA the walk forms is `directory_rva + offset` with
    // `offset + len <= directory_size`, so this one check is what keeps the
    // rest of the arithmetic below inside `u32` — the guest path takes both
    // numbers straight from the guest's own data directory.
    if directory_rva.checked_add(directory_size).is_none() {
        bail!(
            "the resource directory at RVA {directory_rva:#x} declares a size of {directory_size:#x}, which runs past the 32-bit address space"
        );
    }
    let mut walk = Walk {
        directory_rva,
        directory_size,
        read,
        visited: BTreeSet::new(),
        out: Vec::new(),
    };
    walk.directory(0, 0, None, None)?;
    Ok(walk.out)
}

/// The state of one walk: the byte source, the bounds, where it has been and
/// what it has found.
struct Walk<'r> {
    directory_rva: u32,
    directory_size: u32,
    read: &'r mut dyn FnMut(u32, &mut [u8]) -> Result<()>,
    visited: BTreeSet<u32>,
    out: Vec<PeResource>,
}

impl Walk<'_> {
    /// `len` bytes at root-relative `offset`, refused if they do not fit in
    /// the directory.
    fn bytes(&mut self, offset: u32, len: u32, what: &str) -> Result<Vec<u8>> {
        self.check(offset, len, what)?;
        let mut buffer = vec![0u8; len as usize];
        (self.read)(self.directory_rva + offset, &mut buffer)?;
        Ok(buffer)
    }

    /// Refuse `[offset, offset + len)` unless it lies inside the directory.
    fn check(&self, offset: u32, len: u32, what: &str) -> Result<()> {
        let inside = offset
            .checked_add(len)
            .is_some_and(|end| end <= self.directory_size);
        if !inside {
            bail!(
                "the resource directory at RVA {:#x} names {what} at offset {offset:#x} ({len} bytes), past its declared size of {:#x}",
                self.directory_rva,
                self.directory_size
            );
        }
        Ok(())
    }

    fn u16_at(&mut self, offset: u32, what: &str) -> Result<u16> {
        let bytes = self.bytes(offset, 2, what)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32_at(&mut self, offset: u32, what: &str) -> Result<u32> {
        let bytes = self.bytes(offset, 4, what)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// The `IMAGE_RESOURCE_DIR_STRING_U` at `offset`.
    fn string_at(&mut self, offset: u32) -> Result<String> {
        let length = self.u16_at(offset, "a resource name's length")?;
        let bytes = self.bytes(offset + 2, 2 * u32::from(length), "a resource name")?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// The id or name an entry's `Name` field carries.
    fn id_at(&mut self, value: u32, offset: u32) -> Result<ResourceId> {
        if value & RESOURCE_HIGH_BIT != 0 {
            return Ok(ResourceId::Name(
                self.string_at(value & !RESOURCE_HIGH_BIT)?,
            ));
        }
        match u16::try_from(value) {
            Ok(id) => Ok(ResourceId::Id(id)),
            Err(_) => bail!(
                "the resource directory entry at offset {offset:#x} (RVA {:#x}) carries id {value:#x}, which does not fit the 16-bit id the format defines",
                self.directory_rva + offset
            ),
        }
    }

    /// The directory at root-relative `offset`, at `level` (0 type, 1 name,
    /// 2 language), under the type and name the path so far names.
    fn directory(
        &mut self,
        offset: u32,
        level: u8,
        kind: Option<ResourceId>,
        name: Option<ResourceId>,
    ) -> Result<()> {
        if !self.visited.insert(offset) {
            bail!(
                "the resource directory at RVA {:#x} loops: the subdirectory at offset {offset:#x} (RVA {:#x}) is reached a second time, through its own descendants, so the tree has no bottom and is refused rather than followed",
                self.directory_rva,
                self.directory_rva + offset
            );
        }
        let header = self.bytes(offset, DIRECTORY_HEADER_SIZE, "a directory header")?;
        let named = u16::from_le_bytes([header[12], header[13]]);
        let ids = u16::from_le_bytes([header[14], header[15]]);
        let entries = u32::from(named) + u32::from(ids);
        // The whole entry table is checked at once so the count itself is
        // refused when it runs past the directory, not the last entry. The
        // header was just read, so `offset + 16` is inside the directory; the
        // product is at most 65535 * 2 * 8 and cannot overflow.
        self.check(
            offset + DIRECTORY_HEADER_SIZE,
            entries * DIRECTORY_ENTRY_SIZE,
            "a directory's entry table",
        )?;

        for index in 0..entries {
            let at = offset + DIRECTORY_HEADER_SIZE + index * DIRECTORY_ENTRY_SIZE;
            let id_value = self.u32_at(at, "a directory entry")?;
            let target = self.u32_at(at + 4, "a directory entry")?;
            let id = self.id_at(id_value, at)?;
            let is_subdirectory = target & RESOURCE_HIGH_BIT != 0;
            let target = target & !RESOURCE_HIGH_BIT;

            match (level, is_subdirectory) {
                (0, true) => self.directory(target, 1, Some(id), None)?,
                (1, true) => self.directory(target, 2, kind.clone(), Some(id))?,
                (2, false) => {
                    let language = match id {
                        ResourceId::Id(language) => language,
                        ResourceId::Name(text) => bail!(
                            "the resource directory entry at offset {at:#x} (RVA {:#x}) sits at the language level and carries the string name {text:?}; a language is an integer id",
                            self.directory_rva + at
                        ),
                    };
                    let entry = self.bytes(target, DATA_ENTRY_SIZE, "a data entry")?;
                    let field = |at: usize| {
                        u32::from_le_bytes([entry[at], entry[at + 1], entry[at + 2], entry[at + 3]])
                    };
                    self.out.push(PeResource {
                        kind: kind.clone().expect("level 2 is under a type"),
                        name: name.clone().expect("level 2 is under a name"),
                        language,
                        data_rva: field(0),
                        size: field(4),
                        code_page: field(8),
                        entry_rva: self.directory_rva + target,
                    });
                }
                (_, true) => bail!(
                    "the resource directory entry at offset {at:#x} (RVA {:#x}) names a subdirectory at offset {target:#x} below the language level; the format has {LEVELS} levels — type, name, language — and Windows walks no further",
                    self.directory_rva + at
                ),
                (_, false) => bail!(
                    "the resource directory entry at offset {at:#x} (RVA {:#x}) names a data entry at offset {target:#x} at level {level} of the tree, where a subdirectory belongs; a resource has a type, a name and a language before it has data",
                    self.directory_rva + at
                ),
            }
        }
        Ok(())
    }
}

/// The languages the loader tries for one request, in order, and whether it
/// settles for the first entry listed when none of them is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanguageFallback {
    /// Tried in this order, each once.
    pub languages: Vec<u16>,
    /// Whether the first entry of the name's directory is the answer when no
    /// language in the list is present — or whether the lookup fails.
    pub then_first: bool,
}

/// What the host's loader was **measured** to try, in order, when asked for
/// `requested` on a thread and a machine with `languages`.
///
/// Measured on 2026-09-18 by `tests/pe_resources_host_oracle.rs` on a machine
/// whose user and system UI languages are `ru-RU` (`0x0419`), with the thread's
/// UI language set to each of `en-US`, `de-DE` and `ru-RU` in turn, on
/// fixtures carrying every subset of languages that could tell two orders
/// apart, and it is re-measured there on every run. Two facts the
/// documentation does not say drove the shape:
///
/// * **An explicit language never falls past neutral.** A request whose
///   primary language is not `LANG_NEUTRAL` tries the exact `LANGID`, then its
///   primary language with `SUBLANG_NEUTRAL`, then the language-neutral entry,
///   and then **fails** with `ERROR_RESOURCE_LANG_NOT_FOUND` — not the
///   thread's language, not `en-US`, not another sub-language of the same
///   primary (`de-CH` is not an answer to `de-DE`), and not the first entry.
/// * **A neutral request consults two languages and never fails.** A request
///   whose primary language is `LANG_NEUTRAL` — `0` from `FindResourceW`, or
///   `0x0400`/`0x0800`/`0x0c00` (`SUBLANG_DEFAULT`, `SYS_DEFAULT`,
///   `CUSTOM_DEFAULT`, which behave identically) — tries the calling thread's
///   **UI** language (`SetThreadUILanguage` moves it, `SetThreadLocale` does
///   not) and its primary, then the user's default UI language and its
///   primary, then `en-US` and `LANG_ENGLISH`, then neutral, and then the
///   **first entry listed**. A request of exactly `0` differs from `0x0400`
///   in one place: it tries the neutral entry **first**, before the thread's
///   language, where `0x0400` reaches neutral only at the end.
///
/// Whether the second language is the *user's* or the *system's* default UI
/// language could not be told apart on the machine that measured this — both
/// are `ru-RU` there — and the field is named for the user's, which is the
/// one the MUI documentation names.
pub fn language_fallback(requested: u16, languages: ResourceLanguages) -> LanguageFallback {
    let primary = requested & PRIMARY_LANGUAGE_MASK;
    let mut order = if primary != LANG_NEUTRAL {
        vec![requested, primary, LANG_NEUTRAL]
    } else {
        let mut order = Vec::with_capacity(8);
        if requested == LANG_NEUTRAL {
            order.push(LANG_NEUTRAL);
        }
        order.extend([
            languages.thread,
            languages.thread & PRIMARY_LANGUAGE_MASK,
            languages.user,
            languages.user & PRIMARY_LANGUAGE_MASK,
            LANG_ENGLISH_US,
            LANG_ENGLISH,
            LANG_NEUTRAL,
        ]);
        order
    };
    let mut seen = BTreeSet::new();
    order.retain(|language| seen.insert(*language));
    LanguageFallback {
        languages: order,
        then_first: primary == LANG_NEUTRAL,
    }
}

/// Why a lookup found nothing — which is also which `ERROR_RESOURCE_*` the
/// host reports, one per level of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceMiss {
    /// No entry of that type: `ERROR_RESOURCE_TYPE_NOT_FOUND`.
    Type,
    /// The type exists and has no entry of that name:
    /// `ERROR_RESOURCE_NAME_NOT_FOUND`.
    Name,
    /// The name exists in no language the fallback reaches:
    /// `ERROR_RESOURCE_LANG_NOT_FOUND`.
    Language,
}

/// The resource of type `kind` and name `name` that Windows would hand a
/// guest asking for `language` — `None` for `FindResourceW`'s form, which
/// names no language — on the emulated thread, whose languages are
/// [`EMULATED_RESOURCE_LANGUAGES`].
///
/// See [`language_fallback`] for what happens when the language is not there,
/// and [`lookup_resource`] for the same lookup with the languages as an
/// argument and the reason for a miss in the answer.
pub fn find_resource<'r>(
    resources: &'r [PeResource],
    kind: &ResourceId,
    name: &ResourceId,
    language: Option<u16>,
) -> Option<&'r PeResource> {
    lookup_resource(resources, kind, name, language, EMULATED_RESOURCE_LANGUAGES).ok()
}

/// [`find_resource`] on a thread and machine whose languages are `languages`,
/// saying which level of the tree a miss happened at.
///
/// Among the entries whose type and name match, the first whose language is
/// the first of [`language_fallback`]'s list to be present — and, when the
/// request allows it, the first entry listed.
pub fn lookup_resource<'r>(
    resources: &'r [PeResource],
    kind: &ResourceId,
    name: &ResourceId,
    language: Option<u16>,
    languages: ResourceLanguages,
) -> Result<&'r PeResource, ResourceMiss> {
    let of_type: Vec<&PeResource> = resources
        .iter()
        .filter(|resource| resource.kind.answers_to(kind))
        .collect();
    if of_type.is_empty() {
        return Err(ResourceMiss::Type);
    }
    let candidates: Vec<&PeResource> = of_type
        .into_iter()
        .filter(|resource| resource.name.answers_to(name))
        .collect();
    if candidates.is_empty() {
        return Err(ResourceMiss::Name);
    }
    let fallback = language_fallback(language.unwrap_or(LANG_NEUTRAL), languages);
    for wanted in fallback.languages {
        if let Some(found) = candidates
            .iter()
            .find(|resource| resource.language == wanted)
        {
            return Ok(found);
        }
    }
    if fallback.then_first {
        return Ok(candidates[0]);
    }
    Err(ResourceMiss::Language)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_prefixed_string_is_an_id_and_anything_else_is_a_name() {
        assert_eq!(ResourceId::from_guest_string("#16"), ResourceId::Id(16));
        assert_eq!(
            ResourceId::from_guest_string("#x"),
            ResourceId::Name("#x".to_owned())
        );
        assert_eq!(
            ResourceId::from_guest_string("VERSION"),
            ResourceId::Name("VERSION".to_owned())
        );
    }

    #[test]
    fn a_stored_name_answers_to_any_case_of_the_request_only_when_stored_upper_case() {
        let stored = ResourceId::Name("HELLO".to_owned());
        for asked in ["HELLO", "Hello", "hello", "hElLo"] {
            assert!(
                stored.answers_to(&ResourceId::Name(asked.to_owned())),
                "{asked} upper-cases to the stored HELLO"
            );
        }
        assert!(!stored.answers_to(&ResourceId::Name("HELLO2".to_owned())));
        assert!(!stored.answers_to(&ResourceId::Id(1)));
        // A name stored in any other case is what the host measured: found
        // under no spelling at all.
        let mixed = ResourceId::Name("Hello".to_owned());
        for asked in ["HELLO", "Hello", "hello"] {
            assert!(!mixed.answers_to(&ResourceId::Name(asked.to_owned())));
        }
        assert!(ResourceId::Id(1).answers_to(&ResourceId::Id(1)));
        assert!(!ResourceId::Id(1).answers_to(&ResourceId::Id(2)));
    }

    /// The shape the oracle measured, restated on the two pairs that make
    /// every step visible; the oracle itself re-measures it on the host.
    #[test]
    fn the_fallback_orders_are_the_measured_ones() {
        let machine = ResourceLanguages {
            thread: 0x0407,
            user: 0x0419,
        };
        // FindResourceW's request: neutral first, then the thread, the user,
        // English, and the first entry.
        assert_eq!(
            language_fallback(LANG_NEUTRAL, machine),
            LanguageFallback {
                languages: vec![0x0000, 0x0407, 0x0007, 0x0419, 0x0019, 0x0409, 0x0009],
                then_first: true,
            }
        );
        // SUBLANG_DEFAULT: the same list with neutral moved to the end.
        assert_eq!(
            language_fallback(0x0400, machine),
            LanguageFallback {
                languages: vec![0x0407, 0x0007, 0x0419, 0x0019, 0x0409, 0x0009, 0x0000],
                then_first: true,
            }
        );
        // An explicit language: three steps and a failure, whatever the
        // thread and the user speak.
        assert_eq!(
            language_fallback(0x0809, machine),
            LanguageFallback {
                languages: vec![0x0809, 0x0009, 0x0000],
                then_first: false,
            }
        );
        // The emulated pair collapses the neutral list to four steps.
        assert_eq!(
            language_fallback(LANG_NEUTRAL, EMULATED_RESOURCE_LANGUAGES).languages,
            vec![0x0000, 0x0409, 0x0009]
        );
    }

    fn leaf(kind: u16, name: u16, language: u16) -> PeResource {
        PeResource {
            kind: ResourceId::Id(kind),
            name: ResourceId::Id(name),
            language,
            data_rva: 0,
            size: 0,
            code_page: 0,
            entry_rva: u32::from(language),
        }
    }

    #[test]
    fn a_miss_names_the_level_it_happened_at() {
        let resources = [leaf(16, 1, 0x0407), leaf(16, 2, 0x0409)];
        let languages = EMULATED_RESOURCE_LANGUAGES;
        let lookup = |kind: u16, name: u16, language: Option<u16>| {
            lookup_resource(
                &resources,
                &ResourceId::Id(kind),
                &ResourceId::Id(name),
                language,
                languages,
            )
            .map(|found| found.language)
        };
        assert_eq!(lookup(24, 1, None), Err(ResourceMiss::Type));
        assert_eq!(lookup(16, 3, None), Err(ResourceMiss::Name));
        assert_eq!(lookup(16, 1, Some(0x0419)), Err(ResourceMiss::Language));
        // A neutral request settles for the only entry there is.
        assert_eq!(lookup(16, 1, None), Ok(0x0407));
        assert_eq!(lookup(16, 1, Some(0x0400)), Ok(0x0407));
        assert_eq!(lookup(16, 2, Some(0x0809)), Err(ResourceMiss::Language));
        assert_eq!(lookup(16, 2, Some(0x0c09)), Err(ResourceMiss::Language));
    }

    #[test]
    #[cfg(windows)]
    fn the_version_block_of_kernel32_is_read_and_found() {
        let path = r"C:\Windows\System32\kernel32.dll";
        let file = std::fs::read(path).expect("kernel32.dll readable");
        let image = PeImage::load(&file).expect("kernel32.dll loads");
        let resources = read_pe_resources(&image).expect("resource directory parses");
        let version = find_resource(
            &resources,
            &ResourceId::Id(RT_VERSION),
            &ResourceId::Id(1),
            None,
        )
        .expect("kernel32.dll has a version block");
        assert!(
            version.size > 0x100,
            "{} bytes is no VS_VERSIONINFO",
            version.size
        );
        assert!(
            (version.data_rva as usize + version.size as usize) <= image.image().len(),
            "the version block lies inside the image"
        );
    }
}
