//! What the code scan costs type recovery (task P2 of the class-recovery
//! plan): `recover_types` with and without it, **from one build, runs
//! interleaved** — `RecoverOptions::skip_code_scan` is the before, the
//! default the after — so host load and clock speed fall on both alike.
//!
//!     cargo bench -p rdex --bench type_recovery
//!     cargo bench -p rdex --bench type_recovery -- <image> [mapped:<module file>] ...
//!
//! An argument is an image file (`PeImage::load`), or `mapped:` and a
//! memory-layout module file (a process dumper's output: every section at
//! its RVA), which is mapped at its `ImageBase` and read with
//! `PeImage::from_mapped_memory`, the loader's page-file path. With no
//! argument it measures the System32 images the class-recovery corpus uses.
//!
//! The budget is the plan's: at most 2x today's cost. Each line prints the
//! best of the interleaved rounds for each side and the ratio of the two;
//! a ratio above 2 is a finding. Not a gate step: it wants an idle host.

use std::hint::black_box;
use std::time::Instant;

use rdex::pe_image::PeImage;
use rdex::rtti::{RecoverOptions, recover_types_with};
use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

const DEFAULT: &[&str] = &[
    "C:\\Windows\\System32\\msvcp140.dll",
    "C:\\Windows\\System32\\mfc140u.dll",
    "C:\\Windows\\SysWOW64\\mfc140u.dll",
    "C:\\Windows\\System32\\msxml6.dll",
    "C:\\Windows\\System32\\Windows.UI.Xaml.dll",
];

const ROUNDS: usize = 9;

fn mapped(bytes: &[u8]) -> Result<(OwnedMemory, u64), String> {
    let probe = PeImage::load_lenient(bytes)
        .map(|(image, _)| image)
        .map_err(|e| format!("headers: {e}"))?;
    let base = probe.preferred_base();
    let size = probe.size_of_image() as usize;
    drop(probe);
    let mut memory = OwnedMemory::new();
    let len = size.max(bytes.len()).div_ceil(0x1000) * 0x1000;
    memory
        .map(base, len, Permission::READ)
        .map_err(|e| format!("map: {e}"))?;
    memory
        .write_code(base, bytes)
        .map_err(|e| format!("write: {e}"))?;
    Ok((memory, base))
}

fn measure(label: &str, image: &PeImage) {
    let mut before = RecoverOptions::new();
    before.skip_code_scan = true;
    let after = RecoverOptions::new();
    let (mut a, mut b) = (Vec::with_capacity(ROUNDS), Vec::with_capacity(ROUNDS));
    for _ in 0..ROUNDS {
        let t = Instant::now();
        black_box(recover_types_with(image, None, &before).ok());
        a.push(t.elapsed().as_secs_f64());
        let t = Instant::now();
        black_box(recover_types_with(image, None, &after).ok());
        b.push(t.elapsed().as_secs_f64());
    }
    a.sort_by(f64::total_cmp);
    b.sort_by(f64::total_cmp);
    let (best_a, best_b) = (a[0], b[0]);
    let (mid_a, mid_b) = (a[ROUNDS / 2], b[ROUNDS / 2]);
    println!(
        "{label}: without the scan {:.1} ms (median {:.1}), with it {:.1} ms (median {:.1}); ratio {:.2} (medians {:.2}){}",
        best_a * 1e3,
        mid_a * 1e3,
        best_b * 1e3,
        mid_b * 1e3,
        best_b / best_a,
        mid_b / mid_a,
        if best_b / best_a > 2.0 {
            " — over the plan's 2x: a finding"
        } else {
            ""
        }
    );
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();
    let paths: Vec<String> = if args.is_empty() {
        DEFAULT.iter().map(|s| s.to_string()).collect()
    } else {
        args
    };
    for path in paths {
        let (file, is_mapped) = match path.strip_prefix("mapped:") {
            Some(file) => (file.to_string(), true),
            None => (path.clone(), false),
        };
        let bytes = match std::fs::read(&file) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("skipping {file}: {e}");
                continue;
            }
        };
        if is_mapped {
            match mapped(&bytes) {
                Ok((memory, base)) => {
                    let memory: &dyn MemoryTrait = &memory;
                    match PeImage::from_mapped_memory(memory, base) {
                        Ok(image) => measure(&file, &image),
                        Err(e) => eprintln!("skipping {file}: {e}"),
                    }
                }
                Err(e) => eprintln!("skipping {file}: {e}"),
            }
        } else {
            match PeImage::load(&bytes) {
                Ok(image) => measure(&file, &image),
                Err(e) => eprintln!("skipping {file}: {e}"),
            }
        }
    }
}
