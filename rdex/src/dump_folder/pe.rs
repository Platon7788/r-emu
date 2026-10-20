//! The few header fields the folder producer needs, parsed from a module
//! file's first bytes (task ARCH-AUDIT-2a2): no image is loaded, nothing past
//! the headers is read. A file whose first bytes are not a PE's headers is
//! `None`.

/// One section header, with where it lies in the headers.
#[derive(Debug, Clone)]
pub(crate) struct Section {
    pub(crate) name: [u8; 8],
    pub(crate) virtual_size: u32,
    pub(crate) va: u32,
    pub(crate) raw_size: u32,
    pub(crate) raw_ptr: u32,
    pub(crate) characteristics: u32,
    /// The offset of its 40-byte header in the file.
    pub(crate) header_at: u32,
}

impl Section {
    pub(crate) fn name_is(&self, name: &[u8]) -> bool {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        &self.name[..end] == name
    }

    /// One past its last mapped byte, aligned up to `align`.
    pub(crate) fn aligned_end(&self, align: u32) -> u64 {
        let len = u64::from(self.virtual_size.max(self.raw_size));
        align_up(u64::from(self.va) + len, u64::from(align.max(1)))
    }
}

pub(crate) fn align_up(value: u64, align: u64) -> u64 {
    value.div_ceil(align) * align
}

/// The headers of one module file.
#[derive(Debug, Clone)]
pub(crate) struct Headers {
    pub(crate) machine: u16,
    /// The offset of `FileHeader.NumberOfSections`.
    pub(crate) section_count_at: u32,
    pub(crate) time_date_stamp: u32,
    /// The offset of the optional header.
    pub(crate) optional_at: u32,
    pub(crate) wide: bool,
    pub(crate) image_base: u64,
    pub(crate) section_alignment: u32,
    pub(crate) size_of_image: u32,
    pub(crate) checksum: u32,
    pub(crate) dll_characteristics: u16,
    /// The offset of the data directories, and how many there are.
    pub(crate) directories_at: u32,
    pub(crate) directories: Vec<(u32, u32)>,
    pub(crate) sections: Vec<Section>,
}

/// `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`.
pub(crate) const DYNAMIC_BASE: u16 = 0x40;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

impl Headers {
    /// How many bytes of the file the headers and the section table need,
    /// read from what is at hand (at least the DOS and file headers).
    pub(crate) fn needed(bytes: &[u8]) -> Option<usize> {
        let e_lfanew = u32_at(bytes, 0x3c)? as usize;
        let count = u16_at(bytes, e_lfanew + 6)? as usize;
        let optional = u16_at(bytes, e_lfanew + 20)? as usize;
        Some(e_lfanew + 24 + optional + 40 * count)
    }

    /// The headers in `bytes`, or `None` when they are not a PE's.
    pub(crate) fn parse(bytes: &[u8]) -> Option<Headers> {
        if bytes.get(..2)? != b"MZ" {
            return None;
        }
        let e_lfanew = u32_at(bytes, 0x3c)? as usize;
        if bytes.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
            return None;
        }
        let file = e_lfanew + 4;
        let machine = u16_at(bytes, file)?;
        let count = u16_at(bytes, file + 2)?;
        let time_date_stamp = u32_at(bytes, file + 4)?;
        let optional_size = u16_at(bytes, file + 16)? as usize;
        let optional = file + 20;
        let wide = match u16_at(bytes, optional)? {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let image_base = if wide {
            u64_at(bytes, optional + 24)?
        } else {
            u64::from(u32_at(bytes, optional + 28)?)
        };
        let directories_at = optional + if wide { 112 } else { 96 };
        let directory_count = u32_at(bytes, directories_at - 4)?.min(16) as usize;
        let mut directories = Vec::new();
        for index in 0..directory_count {
            let at = directories_at + 8 * index;
            if at + 8 > optional + optional_size {
                break;
            }
            directories.push((u32_at(bytes, at)?, u32_at(bytes, at + 4)?));
        }
        let table = optional + optional_size;
        let mut sections = Vec::new();
        for index in 0..usize::from(count) {
            let at = table + 40 * index;
            let header = bytes.get(at..at + 40)?;
            let mut name = [0u8; 8];
            name.copy_from_slice(&header[..8]);
            sections.push(Section {
                name,
                virtual_size: u32_at(header, 8)?,
                va: u32_at(header, 12)?,
                raw_size: u32_at(header, 16)?,
                raw_ptr: u32_at(header, 20)?,
                characteristics: u32_at(header, 36)?,
                header_at: at as u32,
            });
        }
        Some(Headers {
            machine,
            section_count_at: (file + 2) as u32,
            time_date_stamp,
            optional_at: optional as u32,
            wide,
            image_base,
            section_alignment: u32_at(bytes, optional + 32)?,
            size_of_image: u32_at(bytes, optional + 56)?,
            checksum: u32_at(bytes, optional + 64)?,
            dll_characteristics: u16_at(bytes, optional + 70)?,
            directories_at: directories_at as u32,
            directories,
            sections,
        })
    }

    /// The producer's appended `.idata2`, the one definition of that
    /// evidence (the v1 profile's and [`Headers::mapped_extent`]'s; task R42
    /// review M1): the last of at least two sections, named `.idata2`, raw =
    /// VA. With it, whether it is *placed*: it starts at the aligned end of
    /// the section before it (by that section's virtual size, or by the
    /// larger of its sizes), which is where the profile restores it.
    pub(crate) fn appended_idata2(&self) -> Option<(&Section, bool)> {
        let count = self.sections.len();
        let last = self
            .sections
            .last()
            .filter(|s| count >= 2 && s.name_is(b".idata2") && s.raw_ptr == s.va)?;
        let prev = &self.sections[count - 2];
        let align = u64::from(self.section_alignment.max(1));
        let placed = u64::from(last.va)
            == align_up(u64::from(prev.va) + u64::from(prev.virtual_size), align)
            || u64::from(last.va) == prev.aligned_end(self.section_alignment);
        Some((last, placed))
    }

    /// How many bytes of a module file in memory layout its own header
    /// accounts for (task R42): `SizeOfImage` as written. A producer that
    /// appends `.idata2` ([`Headers::appended_idata2`]: the v1 profile's
    /// evidence, and the passport dialect's appendix) writes `SizeOfImage`
    /// as the restored one plus the appendix, so the two must agree: that
    /// section's aligned end is `SizeOfImage` as written, or the header
    /// contradicts itself and gives no extent. An `.idata2` that is not
    /// placed where the profile restores it gives none either (review M1:
    /// its appended bytes would otherwise be mapped into the address space).
    /// `None` too for a `SizeOfImage` of 0. A number to compare with the
    /// file's length and the manifest's, never a size to reserve or read by.
    pub(crate) fn mapped_extent(&self) -> Option<u64> {
        let size = u64::from(self.size_of_image);
        if size == 0 {
            return None;
        }
        match self.appended_idata2() {
            Some((s, true)) => (s.aligned_end(self.section_alignment) == size).then_some(size),
            Some((_, false)) => None,
            None => Some(size),
        }
    }

    /// The `SizeOfImage` this header's module had before the producer
    /// appended `.idata2` (its RVA, when placed), else `SizeOfImage` as
    /// written: the passport dialect's cross-check of `size` (review M4).
    pub(crate) fn restored_size(&self) -> u64 {
        match self.appended_idata2() {
            Some((s, true)) => u64::from(s.va),
            _ => u64::from(self.size_of_image),
        }
    }

    /// `(offset, len)` of `OptionalHeader.ImageBase`.
    pub(crate) fn image_base_field(&self) -> (u32, u32) {
        if self.wide {
            (self.optional_at + 24, 8)
        } else {
            (self.optional_at + 28, 4)
        }
    }

    /// `(offset, len)` of `OptionalHeader.SizeOfImage`.
    pub(crate) fn size_of_image_field(&self) -> (u32, u32) {
        (self.optional_at + 56, 4)
    }

    /// `(offset, len)` of `OptionalHeader.CheckSum`.
    pub(crate) fn checksum_field(&self) -> (u32, u32) {
        (self.optional_at + 64, 4)
    }

    /// `(offset, len)` of `OptionalHeader.AddressOfEntryPoint`.
    pub(crate) fn entry_point_field(&self) -> (u32, u32) {
        (self.optional_at + 16, 4)
    }

    /// `(offset, len)` of data directory `index`, when the headers have it.
    pub(crate) fn directory_field(&self, index: usize) -> Option<(u32, u32)> {
        (index < self.directories.len()).then(|| (self.directories_at + 8 * index as u32, 8))
    }

    /// The world of the machine: i386 32, AMD64 64.
    pub(crate) fn bitness(&self) -> Option<u32> {
        match self.machine {
            0x014c => Some(32),
            0x8664 => Some(64),
            _ => None,
        }
    }
}
