//! A digest of every PE a directory holds, as `PeImage` maps it — task
//! FUZZ-F1's proof that a change to the image's storage changed no answer.
//!
//!     cargo run --release -p rdex --example image_digest -- <dir>... > digests.txt
//!
//! For each file (`.dll`, `.exe`, `.sys`, `.ocx`, `.cpl`, `.drv`, `.efi`,
//! `.mui` and `.bin`, recursively), one line: the path and a SHA-256 over
//! three loads — strict at the preferred base, strict at a base 16 GiB
//! (PE32+) or 256 MiB (PE32) above it, and lenient at the preferred base.
//! Each load contributes its refusal's sentence, or the image as a process
//! would see it: `SizeOfImage`, the base, the section table, the header
//! span and every section's mapped bytes read back out of the memory
//! `map_into` fills, the relocation sites, and the load's diagnostics. It
//! reads only what every version of `PeImage` answers, so the same file
//! built at two commits digests the same corpus two ways, and `diff` says
//! whether they agree.

use std::path::{Path, PathBuf};

use rdex::pe_image::{LoadOptions, PeImage};
use remu64::memory::{MemoryTrait, OwnedMemory};
use sha2::{Digest, Sha256};

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, out);
        } else if path.extension().is_some_and(|e| {
            let e = e.to_ascii_lowercase();
            [
                "dll", "exe", "sys", "ocx", "cpl", "drv", "efi", "mui", "bin",
            ]
            .iter()
            .any(|x| e == *x)
        }) {
            out.push(path);
        }
    }
}

fn digest_load(hasher: &mut Sha256, loaded: Result<PeImage, String>) {
    let image = match loaded {
        Ok(image) => image,
        Err(error) => {
            hasher.update(b"refused:");
            hasher.update(error.as_bytes());
            return;
        }
    };
    hasher.update(format!("{:#x}@{:#x};", image.size_of_image(), image.base()).as_bytes());
    let mut memory: OwnedMemory = OwnedMemory::new();
    if let Err(error) = image.map_into(&mut memory) {
        hasher.update(format!("map_into:{error:#};").as_bytes());
        return;
    }
    let header_span = image
        .sections()
        .iter()
        .map(|s| s.rva)
        .min()
        .unwrap_or(image.size_of_headers());
    let mut spans = vec![("headers".to_string(), 0u32, header_span)];
    for section in image.sections() {
        hasher.update(
            format!(
                "{}:{:#x}+{:#x}/{:#x}/{:#x}/{:?};",
                section.name,
                section.rva,
                section.mapped_size,
                section.virtual_size,
                section.characteristics,
                section.permission
            )
            .as_bytes(),
        );
        spans.push((section.name.clone(), section.rva, section.mapped_size));
    }
    for (name, rva, size) in spans {
        let mut bytes = vec![0u8; size as usize];
        match memory.read(image.base() + u64::from(rva), &mut bytes) {
            Ok(()) => hasher.update(&bytes),
            Err(error) => hasher.update(format!("{name}:{error};").as_bytes()),
        }
    }
    for site in image.relocations() {
        hasher.update(format!("{:#x}{:?};", site.rva, site.kind).as_bytes());
    }
    hasher.update(format!("{:?}", image.load_notes()).as_bytes());
    hasher.update(format!("{:?}", image.diagnostics()).as_bytes());
}

fn main() {
    let mut files = Vec::new();
    for dir in std::env::args().skip(1) {
        files_under(Path::new(&dir), &mut files);
    }
    files.sort();
    for path in files {
        let Ok(file) = std::fs::read(&path) else {
            continue;
        };
        let mut hasher = Sha256::new();
        let preferred = PeImage::load(&file).map_err(|e| format!("{e:#}"));
        let moved = match &preferred {
            Ok(image) => {
                let step = if image.is_64_bit() { 1 << 34 } else { 1 << 28 };
                Some(image.preferred_base().wrapping_add(step) & 0xFFFF_FFFF_FFFF_0000)
            }
            Err(_) => None,
        };
        digest_load(&mut hasher, preferred);
        if let Some(base) = moved {
            digest_load(
                &mut hasher,
                PeImage::load_with(&file, LoadOptions::strict().base(base))
                    .map(|(image, _)| image)
                    .map_err(|e| e.to_string()),
            );
        }
        digest_load(
            &mut hasher,
            PeImage::load_lenient(&file)
                .map(|(image, _)| image)
                .map_err(|e| e.to_string()),
        );
        let digest = hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        println!("{hex}  {}", path.display());
    }
}
