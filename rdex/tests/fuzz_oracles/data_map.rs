//! The data map's oracle (task K3h): a file of arbitrary bytes through the
//! data map's doors, each held to a bound on the work an **independent**
//! counter saw it do, and on its peak heap and its CPU.
//!
//! It is the `data_map` fuzz target's oracle (`rdex/fuzz/fuzz_targets/
//! data_map.rs`, `cargo xtask fuzz data_map`) and the replay's
//! (`tests/fuzz_regressions.rs`, over `tests/fuzz_regressions/data_map/`
//! and `tests/fuzz_seeds/data_map/`).
//!
//! # Why an independent counter
//!
//! Three security reviews of task K3 found ceilings that bounded the
//! data map's *results* and not its *work*: a reader that read or decoded
//! past every budget and then dropped what it found passed every test of
//! what it kept. The budgets cannot catch that, because a budget sees only
//! what its reader charges. `rdex::work_meter` counts at the source —
//! every byte a data-map reader takes from an image or a dump, every
//! instruction decoded for the map, every instruction a certificate
//! executes — and charges no budget (`data_map::tests::meter` refuses a
//! read that goes around it). This oracle holds those counts to
//!
//! > `per-byte × the image's held bytes + the declared budgets`
//!
//! where the held bytes are the bytes the loaded image's address space
//! holds (`image::held_pages`: the doors' input; sections that alias one
//! raw range make it larger than the file, and every door that reads the
//! image reads it at each RVA) and the declared budgets are the limits of
//! `rdex::limits` that bound a reader's work in that unit ([`READ_BUDGET`],
//! [`DECODE_BUDGET`], [`EMULATION_BUDGET`]). Work that grows past both is
//! work no budget charges.
//!
//! The counter does not see a loop over what was already read (the
//! arbiter's claims, say); this thread's CPU does, and it is held to a
//! bound linear in the held bytes **and the counted work** ([`CPU`]): the
//! counter must explain the time. Peak heap is held to [`peak_bound`].
//!
//! # The doors
//!
//! * `data_map` over the loaded file, with type recovery, the function map
//!   and the pointer tables built beforehand and handed in (unmeasured: each
//!   has its own target), so what is measured is the map's own work;
//! * `data_map_of_memory` over the image's present pages in an engine
//!   memory, nothing handed in: every reader the map runs, as a caller with
//!   only memory runs them.
//!
//! The dump door's work past the static map (`data_map/dump.rs`) is the
//! unit tests' (`data_map::tests::dump`, hostile shapes included): a dump
//! cannot be built per input at a fuzzer's rate.

use std::time::Duration;

use rdex::data_map::{DataMapInputs, DataMapOptions, data_map, data_map_of_memory};
use rdex::limits::{
    MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_STEPS, MAX_CRT_CERTIFICATES,
    MAX_CRT_SHAPE_WORDS_PER_IMAGE, MAX_DATA_STRING_SCAN_BYTES, MAX_INITIALIZER_BYTES,
    MAX_INITIALIZER_FLOW_STEPS, MAX_VECTOR_ITERATOR_CERTIFICATES,
};
use rdex::parsed_image::ParsedImage;
use rdex::pe_image::PeImage;
use rdex::work_meter::{Work, measure as meter};

use super::alloc::{Usage, measure};

/// What one door did.
#[derive(Debug, Clone, Copy)]
pub struct Door {
    pub work: Work,
    pub usage: Usage,
    pub cpu: Duration,
}

/// What one input did: the held bytes and each door.
#[derive(Debug)]
pub struct Checked {
    pub held: u64,
    pub doors: Vec<(&'static str, Door)>,
}

/// # The constants
///
/// Measured 2026-10-10 by the replay (`every_data_map_finding_and_seed_
/// holds_to_its_oracle -- --nocapture`, debug build) over the 25 seeds,
/// both doors; each per-byte figure is about ten times the most any seed
/// reached outside its budgets:
///
/// * **reads**: at most 1.7 bytes per byte held (`certificate-atexit-
///   wrapper`: 21,288 over 12,288) where no budget is spent; the
///   `hostile-zero-fill-strings` inputs read 16.8 MB over 64 KiB held and
///   67.6 MB over 564 KiB, the string reader's 64 MiB budget at work;
/// * **decodes**: at most 1.37 instructions per byte held (the memory door
///   on `hostile-globals-arrays-times-destructor-stores`: 84,118 over
///   61,440; the memory door runs type recovery's code scan, the data map
///   its own two, and the initializer flow);
/// * **CPU**: at most about 70 ns per unit past a few milliseconds of fixed
///   cost (the same input's memory door: 12.5 ms over 178,670 units; the
///   64 MiB string read 24 ns a unit), and the smallest inputs 0.4 to 19 ms;
/// * **peak**: at most 22 bytes per byte held (12.8 MB over 577,536 held,
///   the string read's), and under 400 KB for every other seed.
pub const READ_PER_BYTE: u64 = 16;

/// The instructions decoded per byte the image holds, past
/// [`DECODE_BUDGET`]: see [`READ_PER_BYTE`].
pub const DECODE_PER_BYTE: u64 = 16;

/// The declared budgets on bytes read (`rdex::limits`): the string
/// reader's (`MAX_DATA_STRING_SCAN_BYTES`); the CRT table-shape check's
/// (`MAX_CRT_SHAPE_WORDS_PER_IMAGE` words of at most 8 bytes); the
/// certificates' sandbox pages, each copied from the image at most once a
/// run (`MAX_CERTIFICATE_PAGES` pages, `MAX_CRT_CERTIFICATES` plus
/// `MAX_VECTOR_ITERATOR_CERTIFICATES` runs); and the initializer flow's
/// reads, bounded by its steps (`MAX_INITIALIZER_FLOW_STEPS`, fifteen bytes
/// an instruction) and one window (`MAX_INITIALIZER_BYTES`).
pub const READ_BUDGET: u64 = MAX_DATA_STRING_SCAN_BYTES
    + 8 * MAX_CRT_SHAPE_WORDS_PER_IMAGE
    + (MAX_CRT_CERTIFICATES + MAX_VECTOR_ITERATOR_CERTIFICATES) as u64
        * MAX_CERTIFICATE_PAGES as u64
        * 4096
    + 15 * MAX_INITIALIZER_FLOW_STEPS
    + MAX_INITIALIZER_BYTES as u64;

/// The declared budgets on instructions decoded: the initializer flow's
/// steps (`MAX_INITIALIZER_FLOW_STEPS`) and one window's
/// (`MAX_INITIALIZER_BYTES`), and the certificate sandbox's record of the
/// encodings each run executes (task R22 S1: one decode per distinct
/// instruction a run executes, so at most [`EMULATION_BUDGET`] over every
/// run). The code scans decode each code byte at most once a pass, a term
/// linear in the held bytes.
pub const DECODE_BUDGET: u64 =
    MAX_INITIALIZER_FLOW_STEPS + MAX_INITIALIZER_BYTES as u64 + EMULATION_BUDGET;

/// The declared budget on instructions emulated: every certificate run at
/// its step budget (`MAX_CERTIFICATE_STEPS`, the run that reaches it
/// counted one past it).
pub const EMULATION_BUDGET: u64 =
    (MAX_CRT_CERTIFICATES + MAX_VECTOR_ITERATOR_CERTIFICATES) as u64 * (MAX_CERTIFICATE_STEPS + 1);

/// This thread's CPU per byte held and per unit of counted work, and per
/// input: about ten times the most measured (see [`READ_PER_BYTE`]).
pub const CPU: super::work::Linear = super::work::Linear {
    per_unit: Duration::from_nanos(1_000),
    base: Duration::from_millis(100),
};

/// The peak heap a door may hold: 64 bytes per byte held (about three times
/// the most measured, see [`READ_PER_BYTE`]: the map's items are per byte
/// held), 16 per byte of the file, and 8 MiB.
pub fn peak_bound(file: &[u8], held: u64) -> u64 {
    64 * held + 16 * file.len() as u64 + (8 << 20)
}

/// Every door over `file`, each held to its bounds.
pub fn check(file: &[u8]) -> Result<Checked, String> {
    super::alloc::assert_installed("data_map");
    let Ok((image, _)) = PeImage::load_lenient(file) else {
        return Ok(Checked {
            held: 0,
            doors: Vec::new(),
        });
    };
    let held = super::image::held_pages(&image);
    let mut doors = run_doors(&image);
    let mut over = Vec::new();
    for (name, door) in &doors {
        over.extend(judge(name, file, held, door));
    }
    // CPU on the fastest of up to three runs, as the other oracles do.
    let mut runs = 1;
    while runs < 3 && doors.iter().any(|(_, d)| cpu_over(held, d).is_some()) {
        let again = run_doors(&image);
        for ((_, best), (_, now)) in doors.iter_mut().zip(again) {
            if now.cpu < best.cpu {
                best.cpu = now.cpu;
            }
        }
        runs += 1;
    }
    for (name, door) in &doors {
        if let Some(limit) = cpu_over(held, door) {
            over.push(format!(
                "{name}: {:?} of this thread's CPU in the fastest of {runs} run(s), above {limit:?} ({:?} per byte held and per unit of counted work, {} + {} units, and {:?}): time the counter does not explain",
                door.cpu,
                CPU.per_unit,
                held,
                units(&door.work),
                CPU.base
            ));
        }
    }
    if over.is_empty() {
        Ok(Checked { held, doors })
    } else {
        Err(over.join("; "))
    }
}

fn units(work: &Work) -> u64 {
    work.bytes_read
        .saturating_add(work.decoded)
        .saturating_add(work.emulated)
}

fn cpu_over(held: u64, door: &Door) -> Option<Duration> {
    let limit = CPU.at(held.saturating_add(units(&door.work)));
    (door.cpu > limit).then_some(limit)
}

/// Every bound but CPU's.
fn judge(name: &str, file: &[u8], held: u64, door: &Door) -> Vec<String> {
    let mut over = Vec::new();
    let w = door.work;
    let reads = READ_PER_BYTE * held + READ_BUDGET;
    if w.bytes_read > reads {
        over.push(format!(
            "{name}: read {} bytes of an image holding {held}, above {reads} ({READ_PER_BYTE} a byte held and the declared budgets' {READ_BUDGET}): reading no budget charges",
            w.bytes_read
        ));
    }
    let decodes = DECODE_PER_BYTE * held + DECODE_BUDGET;
    if w.decoded > decodes {
        over.push(format!(
            "{name}: decoded {} instructions of an image holding {held} bytes, above {decodes} ({DECODE_PER_BYTE} a byte held and the declared budgets' {DECODE_BUDGET}): decoding no budget charges",
            w.decoded
        ));
    }
    if w.emulated > EMULATION_BUDGET {
        over.push(format!(
            "{name}: emulated {} instructions, above the declared budgets' {EMULATION_BUDGET}",
            w.emulated
        ));
    }
    let peak = peak_bound(file, held);
    if door.usage.peak as u64 > peak {
        over.push(format!(
            "{name}: held {} bytes at its peak, above {peak} (64 a byte held, 16 a byte of the file, and 8 MiB)",
            door.usage.peak
        ));
    }
    over
}

/// `f` measured three ways.
fn door<T>(f: impl FnOnce() -> T) -> (T, Door) {
    let (((out, work), usage), cpu) = super::work::timed(|| measure(|| meter(f)));
    (out, Door { work, usage, cpu })
}

/// Each door once.
fn run_doors(image: &PeImage) -> Vec<(&'static str, Door)> {
    let mut doors = Vec::new();
    let types = rdex::rtti::recover_types(image, None).ok();
    let functions = rdex::function_map::FunctionMap::of(image, types.as_ref());
    let parsed = ParsedImage::new(image);
    let tables = {
        let pdata = parsed.exception_directory().unwrap_or(&[]);
        rdex::pointer_tables::pointer_tables_from_parsed_with(
            &parsed,
            types.as_ref(),
            pdata,
            None,
            &rdex::pointer_tables::PointerTableOptions::new(),
        )
        .map(|(tables, _)| tables)
        .unwrap_or_default()
    };
    let mut inputs = DataMapInputs::new()
        .functions(&functions)
        .pointer_tables(&tables);
    if let Some(types) = &types {
        inputs = inputs.types(types);
    }
    let (map, measured) = door(|| data_map(&parsed, &inputs, &DataMapOptions::new()));
    drop(map);
    doors.push(("data_map (the file, its inputs handed in)", measured));
    drop(parsed);
    if let Some(memory) = super::image::dump_of(image) {
        let base = image.base();
        let (map, measured) = door(|| {
            data_map_of_memory(&memory, base, &DataMapInputs::new(), &DataMapOptions::new())
        });
        drop(map);
        doors.push((
            "data_map_of_memory (its present pages, nothing handed in)",
            measured,
        ));
    }
    doors
}

/// A one-line summary for the replay.
pub fn summary(checked: &Checked) -> String {
    let doors: Vec<String> = checked
        .doors
        .iter()
        .map(|(name, d)| {
            format!(
                "{name}: read {} decoded {} emulated {} peak {} cpu {:?}",
                d.work.bytes_read, d.work.decoded, d.work.emulated, d.usage.peak, d.cpu
            )
        })
        .collect();
    format!("held {}; {}", checked.held, doors.join("; "))
}
