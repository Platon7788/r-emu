//! A program as a run left it in memory, as a file.

use super::{EmulateOptions, EmulationEnvironment, SavedState};
use crate::cancel::{Checkpoint, PER_READ};
use crate::function_probe::ProbeRefusal;
use crate::pe_imports::{ImportName, PeImport, ThunkWidth};
use crate::pe_imports_rebuild::ImportDirectoryBuilder;
use crate::winapi::probe_trail::{bytes_at, read_any};

/// A program as a run left it: see [`EmulationEnvironment::program_file`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramFile {
    /// The PE file.
    pub file: Vec<u8>,
    /// Its imports: one for each pointer in the image that led to a function of a
    /// library.
    pub imports: Vec<PeImport>,
    /// Pointers to functions whose library is not known, by RVA, with the names.
    /// They are left as they were.
    pub unresolved: Vec<(u32, ImportName)>,
}

/// The header fields, by offset. The headers are those the image was loaded with.
struct Headers {
    bytes: Vec<u8>,
    pe: usize,
    sections: usize,
}

const FILE_RELOCS_STRIPPED: u16 = 1;
const DLL_HIGH_ENTROPY_VA: u16 = 0x20;
const DLL_DYNAMIC_BASE: u16 = 0x40;
/// The file says how its sections are aligned, and that much may be added to it.
const MAX_ALIGNMENT: usize = 1 << 20;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

impl Headers {
    fn u16(&self, at: usize) -> Option<u16> {
        let bytes = self.bytes.get(at..at.checked_add(2)?)?;
        Some(u16::from_le_bytes(bytes.try_into().ok()?))
    }

    fn u32(&self, at: usize) -> Option<u32> {
        let bytes = self.bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    fn put(&mut self, at: usize, bytes: &[u8]) -> Option<()> {
        let to = self.bytes.get_mut(at..at.checked_add(bytes.len())?)?;
        to.copy_from_slice(bytes);
        Some(())
    }

    fn change(&mut self, at: usize, set: u16, clear: u16) -> Option<()> {
        let value = self.u16(at)? & !clear | set;
        self.put(at, &value.to_le_bytes())
    }

    /// The RVA of each section, with where its header is, in the order of the RVAs.
    fn sections(&self) -> Option<Vec<(u32, usize)>> {
        let count = usize::from(self.u16(self.pe + 6)?);
        let at = |n| self.sections + 40 * n;
        let sections = (0..count).map(|n| Some((self.u32(at(n) + 12)?, at(n))));
        let mut sections = sections.collect::<Option<Vec<_>>>()?;
        sections.sort_unstable();
        Some(sections)
    }
}

impl EmulationEnvironment<'_> {
    /// The program as `state` has it in memory, as a PE file that starts at
    /// `entry_va`: the unpacked program, when the run stopped at
    /// [its code](super::Call::until_written_code).
    ///
    /// Every pointer in the image to a function of a library becomes an import,
    /// wherever it lies. The file loads only at the address the image had. Calls that
    /// do not go through such a pointer are not repaired.
    pub fn program_file(
        &self,
        state: SavedState,
        entry_va: u64,
        options: &EmulateOptions,
    ) -> Result<ProgramFile, ProbeRefusal> {
        let refused = |reason| ProbeRefusal::StateNotUsable { reason };
        let saved = self.saved.get(&state.0);
        let saved = saved.ok_or(refused("this environment has no such state"))?;
        let (base, end, width) = self.probe.state.image();
        if !(base..end).contains(&entry_va) {
            return Err(refused("the entry point is not in the image"));
        }
        let checkpoint = Checkpoint::new(options.probe.cancel());
        let mut stride = checkpoint.stride(PER_READ);
        let memory = saved.memory();
        let image = bytes_at(memory, base, end - base, &mut stride);
        let mut image = image.ok_or(ProbeRefusal::Cancelled)?;

        let mut bytes = image[..image.len().min(0x1000)].to_vec();
        read_any(self.probe.state.first_memory(), base, &mut bytes);
        let mut headers = Headers {
            bytes,
            pe: 0,
            sections: 0,
        };
        let (mut imports, mut unresolved) = (Vec::new(), Vec::new());
        let functions = saved.functions();
        for (n, word) in image.chunks_exact(width.bytes()).enumerate() {
            if n % 512 == 0 && stride.tick() {
                return Err(ProbeRefusal::Cancelled);
            }
            let mut value = [0; 8];
            value[..word.len()].copy_from_slice(word);
            let Some((libraries, name)) = functions.get(&u64::from_le_bytes(value)) else {
                continue;
            };
            let iat_rva = (n * width.bytes()) as u32;
            let last = imports.last().map(|last: &PeImport| &last.library);
            // Neighbours are most often of one library.
            let library = last.filter(|last| libraries.contains(last));
            match library.or(libraries.first()) {
                Some(library) => imports.push(PeImport {
                    library: library.clone(),
                    name: name.clone(),
                    iat_rva,
                }),
                None => unresolved.push((iat_rva, name.clone())),
            }
        }
        write(&mut image, &mut headers, base, entry_va, &imports, width)
            .ok_or(refused("its headers cannot be changed"))?;
        Ok(ProgramFile {
            file: image,
            imports,
            unresolved,
        })
    }
}

/// Make `image`, the memory from `base` on, a file with these imports.
fn write(
    image: &mut Vec<u8>,
    headers: &mut Headers,
    base: u64,
    entry: u64,
    imports: &[PeImport],
    width: ThunkWidth,
) -> Option<()> {
    let pe = headers.u32(0x3c)? as usize;
    headers.pe = pe;
    headers.sections = pe + 24 + usize::from(headers.u16(pe + 20)?);
    let sections = headers.sections()?;
    let alignment = headers.u32(pe + 56)? as usize;
    if !(1..=MAX_ALIGNMENT).contains(&alignment) {
        return None;
    }
    let grow = |image: &mut Vec<u8>| {
        while !image.len().is_multiple_of(alignment) {
            image.push(0);
        }
        u32::try_from(image.len()).ok()
    };
    let rva = grow(image)?;
    let directory = ImportDirectoryBuilder::from_imports(imports, width);
    let directory = directory.build(rva).ok()?;
    image.extend(&directory.bytes);
    let size = grow(image)?;

    // Every section lies in the file where it lies in memory; the last one has the
    // imports.
    let ends = sections.iter().skip(1).map(|next| next.0).chain([size]);
    for ((start, at), end) in sections.iter().zip(ends) {
        let length = end.checked_sub(*start)?.to_le_bytes();
        headers.put(at + 8, &length)?;
        headers.put(at + 16, &length)?;
        headers.put(at + 20, &start.to_le_bytes())?;
        let own = |import: &PeImport| (*start..end).contains(&import.iat_rva);
        if imports.iter().any(own) {
            let flags = headers.u32(at + 36)? | SCN_MEM_WRITE;
            headers.put(at + 36, &flags.to_le_bytes())?;
        }
    }
    let first = sections.first()?.0;
    headers.put(pe + 40, &u32::try_from(entry - base).ok()?.to_le_bytes())?;
    match width {
        ThunkWidth::Bits64 => headers.put(pe + 48, &base.to_le_bytes())?,
        ThunkWidth::Bits32 => headers.put(pe + 52, &(base as u32).to_le_bytes())?,
    }
    let alignment = alignment as u32;
    for (at, value) in [(60, alignment), (80, size), (84, first), (88, 0)] {
        headers.put(pe + at, &value.to_le_bytes())?;
    }
    headers.change(pe + 22, FILE_RELOCS_STRIPPED, 0)?;
    headers.change(pe + 94, 0, DLL_DYNAMIC_BASE | DLL_HIGH_ENTROPY_VA)?;
    let directories = match width {
        ThunkWidth::Bits64 => pe + 136,
        ThunkWidth::Bits32 => pe + 120,
    };
    let count = headers.u32(directories - 4)?;
    // What was signed, moved or bound is not in this file.
    let gone = [4, 5, 11, 12].map(|n| (n, 0, 0));
    for (n, rva, size) in [(1, rva, directory.directory_size)].into_iter().chain(gone) {
        if n < count as usize {
            headers.put(directories + 8 * n, &rva.to_le_bytes())?;
            headers.put(directories + 8 * n + 4, &size.to_le_bytes())?;
        } else if n == 1 {
            return None;
        }
    }
    let room = headers.bytes.len().min(first as usize);
    image
        .get_mut(..room)?
        .copy_from_slice(&headers.bytes[..room]);
    Some(())
}
