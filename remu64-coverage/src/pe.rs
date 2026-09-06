//! Just enough PE to find executable bytes and function boundaries.
//!
//! # Why this is parsed by hand
//!
//! An `object` or `goblin` dependency would read these headers for us. Both are
//! larger than the thing they would replace: what this tool needs from a PE is
//! four numbers per section, an image base, and the address of one data
//! directory. Sixty lines of `u32::from_le_bytes` is a smaller surface to review
//! than a crate, it cannot drift under us, and it keeps this crate's dependency
//! list at `remu64` plus the decoder the engine already uses — so a coverage
//! number can never be blamed on a third parser's opinion about a malformed
//! image.
//!
//! Everything here is deliberately *lenient*: a section table that runs off the
//! end of the file stops early rather than erroring, and an RVA that resolves
//! outside any section's raw data yields `None`. These are shipped system
//! binaries being read as a corpus, not loaded; a byte range we cannot resolve
//! contributes nothing to the measurement and must not abort it.

/// One section header, reduced to what a sweep needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    /// Relative virtual address of the section.
    pub va: u32,
    /// Size in memory.
    pub vsize: u32,
    /// File offset of the section's raw data.
    pub raw_ptr: u32,
    /// Size of the raw data on disk.
    pub raw_size: u32,
    /// `IMAGE_SCN_MEM_EXECUTE`.
    pub exec: bool,
}

/// A parsed image.
#[derive(Clone, Debug)]
pub struct Pe {
    /// 32 or 64. Fed straight to `iced_x86::Decoder`, and it decides which
    /// [`remu64::EngineMode`] the probes run in.
    pub bitness: u32,
    pub image_base: u64,
    pub sections: Vec<Section>,
    /// `AddressOfEntryPoint`. Zero for a DLL that declares none, and zero is
    /// therefore "no seed" rather than "seed at the image base".
    pub entry_point: u32,
    /// Every data directory the image declares, `(rva, size)`, in order and
    /// capped at the architectural sixteen. Index 0 is the export directory,
    /// 1 the import directory, 3 the exception directory, 13 the delay-load
    /// descriptor array — see [`crate::imports`].
    pub dirs: Vec<(u32, u32)>,
    /// `(rva, size)` of the exception directory (data directory 3), x64 only.
    ///
    /// This is the whole reason the measurement is trustworthy — see
    /// [`pdata_functions`].
    pub pdata: Option<(u32, u32)>,
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Parse a PE32 or PE32+ image for x86 or x86-64. `None` for anything else —
/// an ARM64 image, a non-PE file, a truncated header.
pub fn parse_pe(b: &[u8]) -> Option<Pe> {
    if b.len() < 0x40 || &b[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = rd32(b, 0x3c)? as usize;
    if e_lfanew + 24 > b.len() || &b[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    let machine = rd16(b, coff)?;
    // x86-64 and i386 only. An ARM64 or IA-64 image is not this project's
    // subject and must not be counted as a zero-coverage binary.
    if machine != 0x8664 && machine != 0x14c {
        return None;
    }
    let nsec = rd16(b, coff + 2)? as usize;
    let opt_size = rd16(b, coff + 16)? as usize;
    let opt = coff + 20;
    if opt + opt_size > b.len() {
        return None;
    }
    let magic = rd16(b, opt)?;
    // `dd_off` is the first data directory; the `NumberOfRvaAndSizes` field
    // that bounds it sits in the four bytes immediately before it in both
    // optional-header shapes.
    let (bitness, image_base, dd_off) = match magic {
        0x10b => (32u32, rd32(b, opt + 28)? as u64, opt + 96),
        0x20b => (64u32, rd64(b, opt + 24)?, opt + 112),
        _ => return None,
    };
    let nrva = rd32(b, dd_off - 4)? as usize;
    let entry_point = rd32(b, opt + 16)?;
    let mut dirs = Vec::new();
    for i in 0..nrva.min(16) {
        let e = dd_off + i * 8;
        match (rd32(b, e), rd32(b, e + 4)) {
            (Some(rva), Some(sz)) => dirs.push((rva, sz)),
            _ => break,
        }
    }
    let pdata = if bitness == 64 && nrva > 3 {
        let e = dd_off + 3 * 8;
        match (rd32(b, e), rd32(b, e + 4)) {
            (Some(rva), Some(sz)) if rva != 0 && sz != 0 => Some((rva, sz)),
            _ => None,
        }
    } else {
        None
    };
    let sec_off = opt + opt_size;
    let mut sections = Vec::new();
    for i in 0..nsec {
        let s = sec_off + i * 40;
        if s + 40 > b.len() {
            break;
        }
        let name = String::from_utf8_lossy(&b[s..s + 8])
            .trim_end_matches('\0')
            .to_string();
        let ch = rd32(b, s + 36)?;
        sections.push(Section {
            name,
            vsize: rd32(b, s + 8)?,
            va: rd32(b, s + 12)?,
            raw_size: rd32(b, s + 16)?,
            raw_ptr: rd32(b, s + 20)?,
            exec: ch & 0x2000_0000 != 0,
        });
    }
    Some(Pe {
        bitness,
        image_base,
        sections,
        entry_point,
        dirs,
        pdata,
    })
}

impl Pe {
    /// The raw bytes behind an RVA range, if it lies inside one section's raw
    /// data. Truncated to what the file actually holds; `None` when nothing is
    /// there.
    pub fn at_rva<'a>(&self, b: &'a [u8], rva: u32, len: u32) -> Option<&'a [u8]> {
        for s in &self.sections {
            let extent = s.vsize.max(s.raw_size);
            if rva < s.va || rva >= s.va.saturating_add(extent) {
                continue;
            }
            let off = (rva - s.va) as usize;
            let avail = (s.raw_size as usize).saturating_sub(off);
            let n = (len as usize).min(avail);
            if n == 0 {
                return None;
            }
            let start = s.raw_ptr as usize;
            let start = start.checked_add(off)?;
            let end = start.checked_add(n)?;
            if end > b.len() {
                return None;
            }
            return Some(&b[start..end]);
        }
        None
    }

    /// One data directory by index, `None` when the image declares fewer or
    /// when the slot is empty. Never invents: an image with `nrva <= i` has no
    /// directory `i`, and reading past the array would read whatever follows.
    pub fn data_dir(&self, i: usize) -> Option<(u32, u32)> {
        match self.dirs.get(i) {
            Some(&(rva, size)) if rva != 0 && size != 0 => Some((rva, size)),
            _ => None,
        }
    }

    /// Is this RVA inside an executable section? The question a code-anchoring
    /// sweep asks of every branch target before it follows it — a target
    /// outside `.text` is data, a forwarder, or a decode that went wrong, and
    /// following it would manufacture code where none exists.
    pub fn is_exec_rva(&self, rva: u32) -> bool {
        self.sections.iter().any(|s| {
            s.exec
                && s.raw_size > 0
                && rva >= s.va
                && rva < s.va.saturating_add(s.vsize.max(s.raw_size))
        })
    }

    /// One past the highest RVA any section covers. The size a per-RVA bitmap
    /// has to be to hold the whole image.
    pub fn max_rva(&self) -> u32 {
        self.sections
            .iter()
            .map(|s| s.va.saturating_add(s.vsize.max(s.raw_size)))
            .max()
            .unwrap_or(0)
    }

    /// A NUL-terminated ASCII string at an RVA — a DLL name or an import name.
    /// Bounded at 512 bytes so a missing terminator cannot run the length of
    /// the section, and `None` rather than a partial string when no terminator
    /// is found in that window.
    pub fn cstr_at_rva(&self, b: &[u8], rva: u32) -> Option<String> {
        let raw = self.at_rva(b, rva, 512)?;
        let end = raw.iter().position(|&c| c == 0)?;
        Some(String::from_utf8_lossy(&raw[..end]).to_string())
    }

    /// Every executable section's raw bytes, with the virtual address the first
    /// byte would live at. The linear sweep's input.
    pub fn exec_ranges<'a>(&self, b: &'a [u8]) -> Vec<(u64, &'a [u8])> {
        let mut out = Vec::new();
        for s in &self.sections {
            if !s.exec || s.raw_size == 0 {
                continue;
            }
            let start = s.raw_ptr as usize;
            let end = (start.saturating_add(s.raw_size as usize)).min(b.len());
            if start >= end {
                continue;
            }
            out.push((self.image_base + s.va as u64, &b[start..end]));
        }
        out
    }
}

/// Function extents `(begin_rva, end_rva)` out of `.pdata`.
///
/// # Why the measurement leans on this
///
/// A linear sweep of `.text` decodes jump tables, alignment padding and string
/// literals as if they were instructions, and every one of those bogus decodes
/// lands in the denominator. The x64 ABI requires a `RUNTIME_FUNCTION` for
/// every non-leaf function, and MSVC emits one for nearly every function it
/// compiles — so the exception directory is a near-complete map of *real code*,
/// supplied by the compiler, with the data-in-code garbage left out. Where it
/// exists, the numbers this tool reports are function-scoped for that reason,
/// and the linear sweep is kept only as the fallback for images that have no
/// `.pdata` at all (every 32-bit one).
///
/// Each entry is three little-endian `u32`s: begin RVA, end RVA, unwind info
/// RVA. Entries whose extent is empty, inverted or absurd (a megabyte of one
/// function) are dropped — those are relocation-flavoured noise, not functions.
pub fn pdata_functions(pe: &Pe, b: &[u8]) -> Vec<(u32, u32)> {
    let Some((rva, size)) = pe.pdata else {
        return Vec::new();
    };
    let Some(raw) = pe.at_rva(b, rva, size) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in raw.as_chunks::<12>().0 {
        let (Some(beg), Some(end)) = (rd32(e, 0), rd32(e, 4)) else {
            continue;
        };
        if end > beg && end - beg < 0x10_0000 {
            out.push((beg, end));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The smallest PE32+ this parser will accept, built field by field so a
    /// test can move exactly one of them.
    ///
    /// Layout: `MZ` stub, `e_lfanew` at 0x3c pointing at 0x80; COFF header;
    /// a 240-byte optional header (`PE32+` with 16 data directories); then the
    /// section table.
    struct PeBuilder {
        machine: u16,
        magic: u16,
        image_base: u64,
        nrva: u32,
        pdata: (u32, u32),
        sections: Vec<Section>,
        /// Raw bytes appended after the headers, at file offset 0x400.
        payload: Vec<u8>,
    }

    const PAYLOAD_OFF: usize = 0x400;

    impl PeBuilder {
        fn new() -> Self {
            PeBuilder {
                machine: 0x8664,
                magic: 0x20b,
                image_base: 0x1_4000_0000,
                nrva: 16,
                pdata: (0, 0),
                sections: Vec::new(),
                payload: Vec::new(),
            }
        }

        fn build(&self) -> Vec<u8> {
            let opt_size: usize = 112 + 16 * 8;
            let pe_off = 0x80usize;
            let coff = pe_off + 4;
            let opt = coff + 20;
            let sec_off = opt + opt_size;
            let mut b = vec![0u8; PAYLOAD_OFF];
            b[0] = b'M';
            b[1] = b'Z';
            b[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
            b[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
            b[coff..coff + 2].copy_from_slice(&self.machine.to_le_bytes());
            b[coff + 2..coff + 4].copy_from_slice(&(self.sections.len() as u16).to_le_bytes());
            b[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
            b[opt..opt + 2].copy_from_slice(&self.magic.to_le_bytes());
            if self.magic == 0x20b {
                b[opt + 24..opt + 32].copy_from_slice(&self.image_base.to_le_bytes());
            } else {
                b[opt + 28..opt + 32].copy_from_slice(&(self.image_base as u32).to_le_bytes());
            }
            let dd_off = if self.magic == 0x20b {
                opt + 112
            } else {
                opt + 96
            };
            b[dd_off - 4..dd_off].copy_from_slice(&self.nrva.to_le_bytes());
            let e = dd_off + 3 * 8;
            b[e..e + 4].copy_from_slice(&self.pdata.0.to_le_bytes());
            b[e + 4..e + 8].copy_from_slice(&self.pdata.1.to_le_bytes());
            for (i, s) in self.sections.iter().enumerate() {
                let o = sec_off + i * 40;
                let name = s.name.as_bytes();
                b[o..o + name.len().min(8)].copy_from_slice(&name[..name.len().min(8)]);
                b[o + 8..o + 12].copy_from_slice(&s.vsize.to_le_bytes());
                b[o + 12..o + 16].copy_from_slice(&s.va.to_le_bytes());
                b[o + 16..o + 20].copy_from_slice(&s.raw_size.to_le_bytes());
                b[o + 20..o + 24].copy_from_slice(&s.raw_ptr.to_le_bytes());
                let ch: u32 = if s.exec { 0x2000_0000 } else { 0x4000_0000 };
                b[o + 36..o + 40].copy_from_slice(&ch.to_le_bytes());
            }
            b.extend_from_slice(&self.payload);
            b
        }
    }

    fn text_section() -> Section {
        Section {
            name: ".text".to_string(),
            va: 0x1000,
            vsize: 0x40,
            raw_ptr: PAYLOAD_OFF as u32,
            raw_size: 0x40,
            exec: true,
        }
    }

    #[test]
    fn a_pe32_plus_image_yields_its_base_bitness_and_sections() {
        let mut pb = PeBuilder::new();
        pb.sections.push(text_section());
        pb.payload = vec![0x90; 0x40];
        let pe = parse_pe(&pb.build()).expect("a well-formed PE32+ must parse");
        assert_eq!(pe.bitness, 64);
        assert_eq!(pe.image_base, 0x1_4000_0000);
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.sections[0].name, ".text");
        assert!(pe.sections[0].exec);
    }

    /// The 32-bit optional header puts `ImageBase` and the data directories at
    /// different offsets. Getting that wrong is silent: the parse still
    /// succeeds and every address is nonsense.
    #[test]
    fn a_pe32_image_reads_its_base_from_the_pe32_offset() {
        let mut pb = PeBuilder::new();
        pb.machine = 0x14c;
        pb.magic = 0x10b;
        pb.image_base = 0x1000_0000;
        pb.sections.push(text_section());
        let pe = parse_pe(&pb.build()).expect("a well-formed PE32 must parse");
        assert_eq!(pe.bitness, 32);
        assert_eq!(pe.image_base, 0x1000_0000);
        // 32-bit images have no exception directory; asking for one anyway is
        // how a 32-bit sweep would silently acquire 64-bit function extents.
        assert_eq!(pe.pdata, None);
    }

    #[test]
    fn a_non_x86_machine_is_refused_rather_than_counted_as_empty() {
        let mut pb = PeBuilder::new();
        pb.machine = 0xaa64; // ARM64
        pb.sections.push(text_section());
        assert!(parse_pe(&pb.build()).is_none());
    }

    #[test]
    fn a_file_that_is_not_a_pe_is_refused() {
        assert!(parse_pe(b"not a pe at all, not even close, but long enough").is_none());
        assert!(parse_pe(&[]).is_none());
        let mut mz = vec![0u8; 0x100];
        mz[0] = b'M';
        mz[1] = b'Z';
        // e_lfanew points at zeroes, so there is no `PE\0\0` signature.
        assert!(parse_pe(&mz).is_none());
    }

    /// `nrva <= 3` means the image does not have an exception directory slot at
    /// all. Reading one anyway would read whatever follows the directories.
    #[test]
    fn a_short_data_directory_yields_no_pdata() {
        let mut pb = PeBuilder::new();
        pb.nrva = 2;
        pb.pdata = (0x2000, 24);
        pb.sections.push(text_section());
        assert_eq!(parse_pe(&pb.build()).unwrap().pdata, None);
    }

    #[test]
    fn at_rva_resolves_inside_a_section_and_declines_outside_it() {
        let mut pb = PeBuilder::new();
        pb.sections.push(text_section());
        pb.payload = (0..0x40u8).collect();
        let buf = pb.build();
        let pe = parse_pe(&buf).unwrap();
        assert_eq!(pe.at_rva(&buf, 0x1000, 4), Some(&[0u8, 1, 2, 3][..]));
        assert_eq!(pe.at_rva(&buf, 0x1010, 2), Some(&[0x10u8, 0x11][..]));
        // Past every section.
        assert_eq!(pe.at_rva(&buf, 0x9000, 4), None);
        // Inside the section but past its raw data: truncated, not invented.
        assert_eq!(pe.at_rva(&buf, 0x1000, 0x100).map(<[u8]>::len), Some(0x40));
    }

    #[test]
    fn exec_ranges_skip_non_executable_sections() {
        let mut pb = PeBuilder::new();
        pb.sections.push(text_section());
        pb.sections.push(Section {
            name: ".rdata".to_string(),
            va: 0x2000,
            vsize: 0x10,
            raw_ptr: PAYLOAD_OFF as u32 + 0x40,
            raw_size: 0x10,
            exec: false,
        });
        pb.payload = vec![0x90; 0x50];
        let buf = pb.build();
        let pe = parse_pe(&buf).unwrap();
        let ranges = pe.exec_ranges(&buf);
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].0, 0x1_4000_0000 + 0x1000);
        assert_eq!(ranges[0].1.len(), 0x40);
    }

    #[test]
    fn pdata_functions_reads_runtime_functions_and_drops_the_nonsense() {
        let mut pb = PeBuilder::new();
        pb.pdata = (0x1000, 4 * 12);
        pb.sections.push(Section {
            name: ".pdata".to_string(),
            va: 0x1000,
            vsize: 4 * 12,
            raw_ptr: PAYLOAD_OFF as u32,
            raw_size: 4 * 12,
            exec: false,
        });
        let entry = |beg: u32, end: u32| {
            let mut v = Vec::new();
            v.extend_from_slice(&beg.to_le_bytes());
            v.extend_from_slice(&end.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v
        };
        pb.payload.extend(entry(0x2000, 0x2040));
        pb.payload.extend(entry(0x2040, 0x2040)); // empty: dropped
        pb.payload.extend(entry(0x3000, 0x2000)); // inverted: dropped
        pb.payload.extend(entry(0x4000, 0x4000 + 0x20_0000)); // absurd: dropped
        let buf = pb.build();
        let pe = parse_pe(&buf).unwrap();
        assert_eq!(pdata_functions(&pe, &buf), vec![(0x2000, 0x2040)]);
    }
}
