//! PE32 discovery through the public file door, after the image oracle.
//! The ordinary and traced doors must agree. Memory, CPU and the decode work
//! follow file length: the decode allowance is derived from the bytes the
//! file holds, not from the code size its headers declare, which is what
//! production's own budget (`Budget::for_image`) follows (task X86-REVIEWFIX,
//! adversarial review Medium 6). Production's reported limit is also held to
//! a restatement of that formula, a tripwire against a changed limit.
use std::time::Duration;

use rdex::function_map::{FunctionMap, FunctionMapOptions};
use rdex::pe_image::PeImage;

#[derive(Debug, Default)]
pub struct Checked {
    pub decoded: u64,
    pub allowance: u64,
    pub peak: usize,
    pub allocated: usize,
    pub cpu: Duration,
    pub skipped: bool,
}

/// Includes the minimum one-MiB decode budget and fixed reader tables.
/// The slope also covers duplicate/aliased sections without reserving from
/// their declared virtual extent. Allocation volume is bounded separately.
pub fn memory_bound(bytes: usize) -> u64 {
    (bytes as u64).saturating_mul(512).saturating_add(64 << 20)
}

/// The decode work a file of `bytes` bytes may cost, from its length alone:
/// `DECODE_PER_FILE_BYTE × bytes + DECODE_BASE`. Production's budget is
/// 4 × the code its sections declare + 1 MiB (at most 256 MiB), so a file
/// that declares far more code than it holds could decode far more than it
/// holds under that budget; this bound is what catches it. The constants:
/// see `DECODE_PER_FILE_BYTE`.
pub fn decode_bound(bytes: usize) -> u64 {
    (bytes as u64)
        .saturating_mul(DECODE_PER_FILE_BYTE)
        .saturating_add(DECODE_BASE)
}

/// The slope, above production's 4 per declared code byte: for a file whose
/// code is what it holds, production's whole budget (4 × code + 1 MiB) fits
/// under this bound, so the bound refuses decode work that followed
/// declared, unheld code, or that aliased sections multiplied past the
/// file's length. Measured 2026-10-31 (task X86-REVIEWFIX,
/// `every_x86_discovery_corpus_input_holds_to_its_oracle` over the 6,130-input
/// campaign corpus, 3,155 of which reach discovery, and the eleven seeds):
/// at most 8.70 decoded bytes per input byte (inputs of 4 KiB and more,
/// base included), 1.0 on the one-MiB `call` stream.
const DECODE_PER_FILE_BYTE: u64 = 16;
/// The base: production's 1 MiB floor and the zero fill a small file
/// declares. Measured the same day: the largest decode of any input is
/// 133,442 bytes, from the 2,560-byte `zero-fill-code-64mib` seed whose
/// `.text` declares 64 MiB (production's budget for it: 256 MiB); the
/// decode cache's unbacked allowance stops it there. The base is 31 times
/// that.
const DECODE_BASE: u64 = 4 << 20;

pub fn check(bytes: &[u8]) -> Result<Checked, String> {
    super::alloc::assert_installed("x86_discovery");
    super::image::check(bytes)?;
    let ((result, usage), cpu) = super::work::timed(|| {
        super::alloc::measure(|| {
            let Ok(image) = PeImage::load(bytes) else {
                return Ok(Checked {
                    skipped: true,
                    ..Checked::default()
                });
            };
            if image.is_64_bit() {
                return Ok(Checked {
                    skipped: true,
                    ..Checked::default()
                });
            }
            let allowance = decode_bound(bytes.len());
            // A restatement, not an independent bound: `Budget::for_image`'s
            // formula over the declared code, a tripwire against a changed
            // limit (the file-linear bound above cannot see one: production's
            // whole budget fits under it for a file that holds its code).
            let restated = image
                .sections()
                .iter()
                .filter(|s| image.is_code_rva(s.rva))
                .map(|s| u64::from(s.virtual_size.max(s.raw_size)))
                .sum::<u64>()
                .saturating_mul(4)
                .saturating_add(1 << 20)
                .min(rdex::limits::MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE);
            drop(image);
            let ordinary = FunctionMap::of_file(bytes);
            let options = FunctionMapOptions::new().with_x86_discovery_trace();
            let traced = FunctionMap::of_file_with(bytes, &options);
            let (ordinary, traced) = match (ordinary, traced) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(_), Err(_)) => {
                    return Ok(Checked {
                        skipped: true,
                        ..Checked::default()
                    });
                }
                _ => return Err("x86_discovery: ordinary/traced success differs".to_owned()),
            };
            if ordinary.fingerprint() != traced.fingerprint() {
                return Err("x86_discovery: trace changed the file map".to_owned());
            }
            let Some(trace) = traced.x86_discovery_trace() else {
                return Ok(Checked {
                    skipped: true,
                    ..Checked::default()
                });
            };
            let decoded = trace
                .bounds
                .get("decode_bytes")
                .ok_or_else(|| "x86_discovery: missing shared decode bound".to_owned())?;
            if decoded.limit != restated {
                return Err(format!(
                    "x86_discovery: production's decode limit {} is not Budget::for_image's restated {restated}",
                    decoded.limit
                ));
            }
            if decoded.used > allowance {
                return Err(format!(
                    "x86_discovery: decoded {} bytes (production's limit {}) over the file-linear allowance {allowance} for a {}-byte file",
                    decoded.used,
                    decoded.limit,
                    bytes.len()
                ));
            }
            // A tripwire, not an independent bound: each limit is production's
            // own, which its work counters refuse to pass. Only the decode
            // allowance above is derived here, from the file's length.
            for (name, bound) in &trace.bounds {
                if bound.used > bound.limit {
                    return Err(format!(
                        "x86_discovery: bound {name} used {} over its limit {}",
                        bound.used, bound.limit
                    ));
                }
            }
            if trace.scope_visits > rdex::limits::MAX_SCOPE_RECORDS_PER_IMAGE {
                return Err("x86_discovery: scope visits exceeded the image allowance".to_owned());
            }
            Ok(Checked {
                decoded: decoded.used,
                allowance,
                ..Checked::default()
            })
        })
    });
    let mut checked: Checked = result?;
    if usage.peak as u64 > memory_bound(bytes.len()) {
        return Err(format!(
            "x86_discovery: peak {} exceeds file-linear {}",
            usage.peak,
            memory_bound(bytes.len())
        ));
    }
    // Measured 2026-10-29 over the 5,319-input campaign corpus and the ten
    // seeds: at most 645.5 bytes allocated per input byte (inputs of 4 KiB and
    // more) and 6,600,859 bytes in all; the 1 MiB call stream 39 per byte.
    // The slope is over twelve times the first, the base ten times the second.
    let volume = (bytes.len() as u64)
        .saturating_mul(8_192)
        .saturating_add(64 << 20);
    if usage.total as u64 > volume {
        return Err(format!(
            "x86_discovery: allocated {} exceeds file-linear {volume}",
            usage.total
        ));
    }
    super::work::hold(
        "x86_discovery",
        "file bytes",
        cpu,
        bytes.len() as u64,
        super::work::Linear {
            per_unit: Duration::from_micros(20),
            base: Duration::from_secs(2),
        },
    )?;
    checked.peak = usage.peak;
    checked.allocated = usage.total;
    checked.cpu = cpu;
    Ok(checked)
}
