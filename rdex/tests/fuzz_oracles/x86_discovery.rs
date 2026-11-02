//! PE32 discovery through the public file door, after the image oracle.
//! The ordinary and traced doors must agree. Memory and CPU follow file
//! length. Production's work follows the executable bytes the file holds,
//! not the code size its headers declare (task X86-BOUNDS-M2, adversarial
//! review C, Medium 2, remedy (a)): every production-only work counter, and
//! the decode work through them, is held here to the bound production now
//! states over those bytes (`limits::x86_work_basis`). The shared decode
//! budget still follows the declared code (`Budget::for_image`, as the
//! laboratory defines it); its reported limit is held to a restatement of
//! that formula, a tripwire against a changed limit.
use std::time::Duration;

use rdex::function_map::{FunctionMap, FunctionMapOptions};
use rdex::pe_image::PeImage;

#[derive(Debug, Default)]
pub struct Checked {
    pub decoded: u64,
    pub allowance: u64,
    /// The executable bytes the image holds, `present` in the bounds below.
    pub present: u64,
    /// Production's instruction visits.
    pub visits: u64,
    /// Production's relation visits.
    pub relation_visits: u64,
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

/// The executable bytes `image` holds: the present bytes of every section
/// whose start is code, which is what production's work basis follows (its
/// `Backed`, computed here through the public image API). At most the
/// file's length, unless section headers map one raw range at several
/// RVAs, when each mapping counts; never declared zero fill.
pub fn present_code(image: &PeImage) -> u64 {
    image
        .sections()
        .iter()
        .filter(|s| image.is_code_rva(s.rva))
        .flat_map(|s| image.image().runs(s.rva as usize..s.end_rva() as usize))
        .map(|(_, bytes)| bytes.len() as u64)
        .sum()
}

/// The work production states for `present` executable bytes held
/// (`limits::x86_work_basis`, restated: the crate's constants are not
/// public): `ceil(per_64 / 64 * (20 * present + 1.5 MiB))` units of a counter
/// whose limit production takes as `per_64` sixty-fourths of its work basis.
/// The basis is the smaller of this and the decode budget, so this is an
/// upper bound whatever the sections declare.
pub fn work_bound(present: u64, per_64: u64) -> u64 {
    present
        .saturating_mul(WORK_BYTES_PER_PRESENT_BYTE)
        .saturating_add(WORK_BASE_BYTES)
        .saturating_mul(per_64)
        .div_ceil(64)
}

/// The decode work a file whose code holds `present` bytes may cost: at most
/// [`DECODE_PER_VISIT`] bytes per instruction visit, so at most
/// `375 * present + 29,491,200` bytes (and never above the shared budget).
/// Until task X86-BOUNDS-M2 this was `16 * file + 4 MiB`, a bound measured
/// over the campaign corpus (8.70 decoded bytes per input byte at most) that
/// production did not guarantee: its work bounds followed the declared code,
/// so a stretch of zero fill that each of many roots re-enters was walked
/// once per root (the seed `zero-fill-reentered-by-every-root`: 60,945,501
/// instruction visits from 8,704 bytes before the task).
pub fn decode_bound(present: u64) -> u64 {
    work_bound(present, VISITS_PER_64).saturating_mul(DECODE_PER_VISIT)
}

/// Production's work basis per present executable byte, and its constant:
/// `limits::X86_WORK_BYTES_PER_BACKED_BYTE` and `X86_WORK_BASE_BYTES`, the
/// decode budget's `4 * code + 1 MiB` over the present bytes and the two
/// two-byte zero-fill entries per present byte, plus 65,536, that the
/// decode cache admits.
const WORK_BYTES_PER_PRESENT_BYTE: u64 = 20;
const WORK_BASE_BYTES: u64 = (1 << 20) + 4 * 2 * 65_536;
/// The bounds production takes over its work basis, in 64ths
/// (`limits::X86_*_PER_64_BUDGET_BYTES`), by the trace's row name. The
/// lookahead row is at most a 1,024th of the relation visits.
const VISITS_PER_64: u64 = 80;
const WORK_ROWS: [(&str, u64); 5] = [
    ("instruction_visits", VISITS_PER_64),
    ("relation_visits", 68),
    ("relation_entries", 17),
    ("proposals", 4),
    ("dispatch_slot_reads", 1),
];
/// The most bytes one instruction visit charges to the shared decode
/// budget: an instruction's length, or 15 when it does not decode; the
/// closed-form R4 pass charges its members' sum with as many visits.
const DECODE_PER_VISIT: u64 = 15;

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
            let present = present_code(&image);
            let allowance = decode_bound(present);
            // A restatement, not an independent bound: `Budget::for_image`'s
            // formula over the declared code, a tripwire against a changed
            // limit (the work bounds below cannot see one: the shared budget
            // is not a production-only bound, and its decode work is held
            // through the instruction visits).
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
            // Production's work, held to the bound it states over the bytes
            // present (task X86-BOUNDS-M2): the counter itself, not only its
            // limit, so a counter that outgrew its limit is seen here too.
            let row = |name: &str| {
                trace
                    .bounds
                    .get(name)
                    .ok_or_else(|| format!("x86_discovery: missing work bound {name}"))
            };
            for (name, per_64) in WORK_ROWS {
                let bound = work_bound(present, per_64);
                let used = row(name)?.used;
                if used > bound {
                    return Err(format!(
                        "x86_discovery: {name} {used} over the {bound} production states for {present} executable bytes held ({}-byte file)",
                        bytes.len()
                    ));
                }
            }
            let visits = row("instruction_visits")?.used;
            let relation_visits = row("relation_visits")?.used;
            let lookahead = row("dispatch_lookahead_reads")?.used;
            if lookahead > relation_visits / 1024 {
                return Err(format!(
                    "x86_discovery: {lookahead} lookahead reads over a 1,024th of {relation_visits} relation visits"
                ));
            }
            if decoded.used > visits.saturating_mul(DECODE_PER_VISIT) || decoded.used > allowance {
                return Err(format!(
                    "x86_discovery: decoded {} bytes (production's limit {}) in {visits} instruction visits, over {DECODE_PER_VISIT} a visit or the allowance {allowance} for {present} executable bytes held ({}-byte file)",
                    decoded.used,
                    decoded.limit,
                    bytes.len()
                ));
            }
            // A tripwire, not an independent bound: each limit is production's
            // own, which its work counters refuse to pass. The bounds above are
            // derived here, from the bytes present.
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
                present,
                visits,
                relation_visits,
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
    // The base covers the constant term of the work production states for
    // any file (task X86-BOUNDS-M2: 1,966,080 instruction visits and
    // 1,671,168 relation visits a door, see `work_bound`), which a file of a
    // few KB can reach: the `zero-fill-reentered-by-every-root` seed spends
    // 1.53 s of a debug build's CPU on its 2,004,480 visits through both
    // doors (2026-11-02), 70% of the 2.17 s the old 2 s base gave its 8,704
    // bytes. 4 s is 2.6 times it. That is measured on a shape that reaches
    // the instruction-visit constant only; one that also spends the
    // relation-visit constant has not been measured, and is what to measure
    // first if this base is ever reached.
    super::work::hold(
        "x86_discovery",
        "file bytes",
        cpu,
        bytes.len() as u64,
        super::work::Linear {
            per_unit: Duration::from_micros(20),
            base: Duration::from_secs(4),
        },
    )?;
    checked.peak = usage.peak;
    checked.allocated = usage.total;
    checked.cpu = cpu;
    Ok(checked)
}
