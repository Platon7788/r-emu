//! PE32 discovery through the public file door, after the image oracle.
//! The ordinary and traced doors must agree. Memory and CPU follow file
//! length, while the independent decode allowance follows Budget::for_image.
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
            let code: u64 = image
                .sections()
                .iter()
                .filter(|s| image.is_code_rva(s.rva))
                .map(|s| u64::from(s.virtual_size.max(s.raw_size)))
                .sum();
            let allowance = code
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
            if decoded.limit != allowance || decoded.used > allowance {
                return Err(format!(
                    "x86_discovery: decoded {} / reported {} / independent allowance {allowance}",
                    decoded.used, decoded.limit
                ));
            }
            // A tripwire, not an independent bound: each limit is production's
            // own, which its work counters refuse to pass. Only the decode
            // allowance above is recomputed here from the file.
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
