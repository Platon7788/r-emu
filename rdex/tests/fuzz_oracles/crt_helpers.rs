//! The CRT helpers' oracle (task R22 S4): a file of arbitrary bytes through
//! `rdex::crt_helpers`, on the named pass (the image's exports and imports
//! read) and the blind one (`ignore_image_names`), each held to a bound on
//! the work an **independent** counter (`rdex::work_meter`) saw it do, on
//! its anchor proposals, on its peak heap and on this thread's CPU.
//!
//! It is the `crt_helpers` fuzz target's oracle (`rdex/fuzz/fuzz_targets/
//! crt_helpers.rs`, `cargo xtask fuzz crt_helpers`) and the replay's
//! (`tests/fuzz_regressions.rs`, over `tests/fuzz_regressions/crt_helpers/`
//! and `tests/fuzz_seeds/crt_helpers/`). The seeds are synthetic: written
//! by `crt_helpers::certificate::tests` from the bodies its own tests lay
//! (`cargo test -p rdex --lib bless_the_crt_helpers_fuzz_seeds --
//! --ignored`), never cut from a shipped image.
//!
//! # The linear-work constant (task R22 design §3.6, M-8)
//!
//! * **Emulated:** every certificate run of one image together executes at
//!   most `MAX_CRT_HELPER_STEPS_PER_IMAGE`, plus the overshoot the limit
//!   states: the budget is compared before each certificate, and one
//!   certificate makes at most eight runs of `MAX_CERTIFICATE_STEPS` (the
//!   run that reaches it counted one past it).
//! * **Proposals:** at most `MAX_CRT_HELPER_CANDIDATES_PER_SHAPE` bodies per
//!   anchor shape (a quarter for `SmallN`) are answered, as a helper decided
//!   by that anchor or as a candidate: the per-shape cap, which mutation
//!   probe 9 lifts.
//! * **Decoded:** the anchor scan decodes each code byte at most once a
//!   pass (`MAX_CODE_SCAN_BYTES_PER_IMAGE` past that), the x64 prologues at
//!   most theirs, and the sandbox one instruction per distinct instruction
//!   a run executes: [`DECODE_PER_BYTE`] a byte held, plus the emulation
//!   bound.
//! * **Read:** a run copies an image page at most once; a step touches at
//!   most two new pages: [`READ_PER_BYTE`] a byte held, plus two pages per
//!   emulated instruction.

use std::time::Duration;

use rdex::crt_helpers::{
    AnchorShape, CrtHelperNameSource, CrtHelperOptions, CrtHelpers, IdentitySource, crt_helpers,
};
use rdex::limits::{
    MAX_CERTIFICATE_STEPS, MAX_CRT_HELPER_CANDIDATES_PER_SHAPE, MAX_CRT_HELPER_STEPS_PER_IMAGE,
};
use rdex::parsed_image::ParsedImage;
use rdex::pe_image::PeImage;
use rdex::work_meter::{Work, measure as meter};

use super::alloc::{Usage, measure};

/// What one pass did.
#[derive(Debug, Clone)]
pub struct Door {
    pub work: Work,
    pub usage: Usage,
    pub cpu: Duration,
    /// Helpers, candidates and partial reasons answered.
    pub answered: (usize, usize, usize),
}

/// What one input did: the held bytes and each pass.
#[derive(Debug)]
pub struct Checked {
    pub held: u64,
    pub doors: Vec<(&'static str, Door)>,
}

/// The certificate instructions one image may execute: the per-image
/// budget and one certificate's overshoot (eight runs).
pub const EMULATION_BOUND: u64 = MAX_CRT_HELPER_STEPS_PER_IMAGE + 8 * (MAX_CERTIFICATE_STEPS + 1);

/// Instructions decoded per byte the image holds, past the emulation bound.
///
/// # The constants
///
/// Measured 2026-10-23 by the replay (`every_crt_helpers_finding_and_seed_
/// holds_to_its_oracle -- --nocapture`, debug build) over the ten synthetic
/// seeds, both passes: at most 0.31 instructions decoded per byte held
/// (`hostile-named-spinners`, 6,408 over 20,480), at most 0.25 bytes read
/// per byte held where no certificate ran, at most 1.4 MB of peak heap
/// (`x86-named-by-exports`), and about 1.04 µs of CPU per unit of counted
/// work (`hostile-named-spinners`: 1.09 s over 1,048,832 emulated
/// instructions, the image's step budget spent). Each per-byte and
/// per-unit figure is about ten times the most measured; the budget terms
/// are the limits' own.
pub const DECODE_PER_BYTE: u64 = 4;

/// Bytes read per byte the image holds, past the certificates' pages: see
/// [`DECODE_PER_BYTE`].
pub const READ_PER_BYTE: u64 = 16;

/// Bytes an input may read whatever it holds: a few words at the image's
/// fixed places (the entry point's six-byte `jmp [IAT]` test, a thunk's
/// five bytes, the load config's cookie). The two first `crt_helpers`
/// findings (2026-10-23) read 4,103 and 8,199 bytes of images holding
/// none: the anchor scan read a section's zero fill, fixed in
/// `crt_helpers::anchors` (only held bytes are scanned); after it they read
/// 7 bytes.
pub const READ_BASE: u64 = 4096;

/// Image pages a certificate run may copy per instruction it executes: the
/// fetch's and two operands'.
pub const PAGE_READS_PER_STEP: u64 = 3;

/// Image pages a body's certificate may copy before its first instruction:
/// one a run, at most 22 runs (three roles of the alloca family, run out;
/// `rdex::limits::MAX_CRT_HELPER_STEPS_PER_IMAGE`'s doc). Every body run is
/// answered, as a helper or as a candidate, or counted as left.
pub const RUNS_PER_BODY: u64 = 22;

/// This thread's CPU per byte held and per unit of counted work, and per
/// input (see [`DECODE_PER_BYTE`]).
pub const CPU: super::work::Linear = super::work::Linear {
    per_unit: Duration::from_nanos(10_000),
    base: Duration::from_millis(200),
};

/// The peak heap a pass may hold: 64 bytes per byte held, 16 per byte of
/// the file, 32 KiB per answered body (its runs, each with its inputs,
/// encodings and page log: about 3.3 KB a body measured,
/// `hostile-named-spinners`), and 16 MiB (a run's sandbox: its pages are
/// at most `MAX_CERTIFICATE_PAGES`, freed with the run).
pub fn peak_bound(file: &[u8], held: u64, bodies: u64) -> u64 {
    64 * held + 16 * file.len() as u64 + (32 << 10) * bodies + (16 << 20)
}

/// The peak heap of the image's import walk per byte held, which
/// `crt_helpers` reads and does not own: every IAT slot (4 bytes on x86) is
/// one `PeImport` holding its library's name and its own, each up to
/// `MAX_IMPORT_NAME_LENGTH` (4,096) bytes and cloned per slot, so about
/// 2 KiB of heap per byte held, doubled for the vector's growth. Fuzz run 2
/// of `crt_helpers` (2026-10-23) found a 5,958-byte file holding 12,288
/// bytes whose walk peaked at 26.6 MB (2,167 bytes per byte held): linear,
/// with a constant a library name shared per descriptor would cut by about
/// a thousand (ticket IMPORT-NAME-CLONES, task R22 S4 report). Since task
/// IMPNAME one walk copies at most `MAX_IMPORT_NAME_BYTES` (64 MiB) of
/// names: both bounds hold, and the smaller applies (this one for small
/// inputs, the ceiling for large ones).
pub const IMPORT_PEAK_PER_BYTE: u64 =
    2 * (2 * rdex::limits::MAX_IMPORT_NAME_LENGTH as u64 + 128) / 4;

/// The cap of a shape (the answer's rule, stated again here).
fn cap(shape: AnchorShape) -> usize {
    if shape == AnchorShape::SmallN {
        (MAX_CRT_HELPER_CANDIDATES_PER_SHAPE / 4).max(1)
    } else {
        MAX_CRT_HELPER_CANDIDATES_PER_SHAPE
    }
}

/// The bodies each anchor shape answered: candidates by their shape, and
/// helpers whose identity an anchor decided. The shapes no certificate is
/// capped by are left out: a body's own name (`Named`), an import
/// (`ImportCall`, never run) and a handler record (never run).
fn per_shape(answer: &CrtHelpers) -> Vec<(AnchorShape, usize)> {
    let mut counts: Vec<(AnchorShape, usize)> = Vec::new();
    let mut add = |shape: AnchorShape| {
        if matches!(
            shape,
            AnchorShape::Named | AnchorShape::ImportCall | AnchorShape::HandlerRecord
        ) {
            return;
        }
        match counts.iter_mut().find(|(s, _)| *s == shape) {
            Some((_, n)) => *n += 1,
            None => counts.push((shape, 1)),
        }
    };
    for candidate in &answer.candidates {
        add(candidate.shape);
    }
    for helper in &answer.helpers {
        if let IdentitySource::Anchor { shape, .. } = &helper.identity.decided_by {
            add(*shape);
        }
    }
    counts
}

/// Every pass over `file`, each held to its bounds.
pub fn check(file: &[u8]) -> Result<Checked, String> {
    super::alloc::assert_installed("crt_helpers");
    let Ok((image, _)) = PeImage::load_lenient(file) else {
        return Ok(Checked {
            held: 0,
            doors: Vec::new(),
        });
    };
    let held = super::image::held_pages(&image);
    let map = rdex::function_map::FunctionMap::of(&image, None);
    let (mut doors, mut over) = run_doors(&image, &map)?;
    for (name, door) in &doors {
        over.extend(judge(name, file, held, door));
    }
    // CPU on the fastest of up to three runs, as the other oracles do.
    let mut runs = 1;
    while runs < 3 && doors.iter().any(|(_, d)| cpu_over(held, d).is_some()) {
        let (again, _) = run_doors(&image, &map)?;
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

/// Every bound but CPU's and the shapes'.
fn judge(name: &str, file: &[u8], held: u64, door: &Door) -> Vec<String> {
    let mut over = Vec::new();
    let w = door.work;
    if w.emulated > EMULATION_BOUND {
        over.push(format!(
            "{name}: emulated {} instructions, above {EMULATION_BOUND} (MAX_CRT_HELPER_STEPS_PER_IMAGE and one certificate's eight runs past it)",
            w.emulated
        ));
    }
    let decodes = DECODE_PER_BYTE * held + EMULATION_BOUND;
    if w.decoded > decodes {
        over.push(format!(
            "{name}: decoded {} instructions of an image holding {held} bytes, above {decodes} ({DECODE_PER_BYTE} a byte held and the emulation bound): decoding no budget charges",
            w.decoded
        ));
    }
    let bodies = (door.answered.0 + door.answered.1) as u64;
    let reads = READ_BASE
        + READ_PER_BYTE * held
        + PAGE_READS_PER_STEP * 4096 * w.emulated.min(EMULATION_BOUND)
        + RUNS_PER_BODY * 4096 * bodies;
    if w.bytes_read > reads {
        over.push(format!(
            "{name}: read {} bytes of an image holding {held}, above {reads} ({READ_PER_BYTE} a byte held, {PAGE_READS_PER_STEP} pages an emulated instruction and {RUNS_PER_BODY} an answered body, {bodies} bodies): reading no budget charges",
            w.bytes_read
        ));
    }
    let peak = peak_bound(file, held, bodies);
    if door.usage.peak as u64 > peak {
        over.push(format!(
            "{name}: held {} bytes at its peak, above {peak} (64 a byte held, 16 a byte of the file, 32 KiB an answered body, and 16 MiB; {held} held, {bodies} bodies, {} emulated)",
            door.usage.peak, w.emulated
        ));
    }
    over
}

/// One pass, measured three ways, and its shapes judged.
fn door(
    name: &'static str,
    parsed: &ParsedImage<'_>,
    map: &rdex::function_map::FunctionMap,
    options: &CrtHelperOptions,
    over: &mut Vec<String>,
) -> Result<Door, String> {
    let (((answer, work), usage), cpu) =
        super::work::timed(|| measure(|| meter(|| crt_helpers(parsed, map, options))));
    let answer = answer.map_err(|_| format!("{name}: cancelled without a cancel probe"))?;
    // A caller's `__imp_` name names an import slot, never a body (review
    // I-2, both halves; R1-M3 lists one).
    for helper in &answer.helpers {
        if let IdentitySource::Name {
            source: CrtHelperNameSource::Symbols,
            name: named,
        } = &helper.identity.decided_by
            && named
                .rsplit('!')
                .next()
                .unwrap_or(named)
                .starts_with("__imp_")
        {
            over.push(format!(
                "{name}: a helper named by the caller's import slot name {named:?}: {:?}",
                helper.body
            ));
        }
    }
    for (shape, n) in per_shape(&answer) {
        if n > cap(shape) {
            over.push(format!(
                "{name}: {n} bodies answered by the {shape:?} anchor, above its cap of {} (MAX_CRT_HELPER_CANDIDATES_PER_SHAPE): work past the per-shape cap",
                cap(shape)
            ));
        }
    }
    Ok(Door {
        work,
        usage,
        cpu,
        answered: (
            answer.helpers.len(),
            answer.candidates.len(),
            answer.partial.len(),
        ),
    })
}

/// The passes by name, and the shape findings.
type Doors = (Vec<(&'static str, Door)>, Vec<String>);

/// Each pass once: (doors, the shape findings).
fn run_doors(image: &PeImage, map: &rdex::function_map::FunctionMap) -> Result<Doors, String> {
    let parsed = ParsedImage::new(image);
    let mut over = Vec::new();
    // The import walk is `crt_helpers`' input, read once by the parsed
    // image and held to its own bound ([`IMPORT_PEAK_PER_BYTE`]); the
    // passes after it are measured on their own work.
    let (_, imports) = measure(|| parsed.imports_with_notes().map(|i| i.0.len()).ok());
    let held = super::image::held_pages(image);
    let bound = IMPORT_PEAK_PER_BYTE * held + (16 << 20);
    if imports.peak as u64 > bound {
        over.push(format!(
            "the import walk: held {} bytes at its peak, above {bound} ({IMPORT_PEAK_PER_BYTE} a byte held and 16 MiB)",
            imports.peak
        ));
    }
    let named = door(
        "crt_helpers (named)",
        &parsed,
        map,
        &CrtHelperOptions::new(),
        &mut over,
    )?;
    let blind = door(
        "crt_helpers (blind)",
        &parsed,
        map,
        &CrtHelperOptions::new().ignore_image_names(true),
        &mut over,
    )?;
    // Review M-5 (task R22 fix round 2): the caller's symbols, naming
    // starts of the map a probe, alone (every run decoded for its entries)
    // and listed (the prefilter kept): both named paths held to the bounds.
    let role = if image.is_64_bit() {
        "__chkstk"
    } else {
        "_chkstk"
    };
    let base = image.base();
    // Eight starts, not all: naming every start spent the per-image step
    // budget on each input, and the fuzzer ran 6 inputs a second (fix
    // round 2, measured). Eight drive both paths through naming, the
    // certificates and the bounds.
    let mut starts = map
        .functions()
        .iter()
        .map(|f| f.start)
        .chain(map.candidates().iter().map(|c| c.start));
    let mut list: Vec<(u64, String)> = starts
        .by_ref()
        .take(8)
        .map(|rva| (base + u64::from(rva), role.to_string()))
        .collect();
    // Review R1-M3: three entries the list must refuse, so the fuzzer runs
    // each refusal: the ninth start named as its import slot (`__imp_`),
    // the first import's slot named as the role, and the first byte past
    // the last executable section named as the role. Only the first is
    // judged (below, on every door): no helper is ever named `__imp_` by
    // the caller. The other two may coincide with a start the resolver is
    // asked at anyway, so they are run, not judged.
    if let Some(ninth) = starts.next() {
        list.push((base + u64::from(ninth), format!("__imp_{role}")));
    }
    if let Some(slot) = parsed
        .imports_with_notes()
        .ok()
        .and_then(|imports| imports.0.first().map(|import| import.iat_rva))
    {
        list.push((base + u64::from(slot), role.to_string()));
    }
    // `IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE`, spelled out: the fuzz
    // crate that includes this file does not depend on `object`.
    const CODE: u32 = 0x2000_0000 | 0x0000_0020;
    let past_code = image
        .sections()
        .iter()
        .filter(|s| s.characteristics & CODE != 0)
        .map(|s| s.end_rva())
        .max();
    if let Some(past) = past_code {
        list.push((base + u64::from(past), role.to_string()));
    }
    // One name an address: the first listed wins, as a caller's map would.
    let mut names: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    for (va, name) in &list {
        names.entry(*va).or_insert_with(|| name.clone());
    }
    let resolver: std::sync::Arc<dyn Fn(u64) -> Option<String> + Send + Sync> =
        std::sync::Arc::new(move |va| names.get(&va).cloned());
    let resolved = door(
        "crt_helpers (resolver)",
        &parsed,
        map,
        &CrtHelperOptions::new().with_symbols(resolver.clone()),
        &mut over,
    )?;
    let listed = door(
        "crt_helpers (listed)",
        &parsed,
        map,
        &CrtHelperOptions::new()
            .with_symbols(resolver)
            .with_symbol_list(std::sync::Arc::from(list)),
        &mut over,
    )?;
    Ok((
        vec![
            ("crt_helpers (named)", named),
            ("crt_helpers (blind)", blind),
            ("crt_helpers (resolver)", resolved),
            ("crt_helpers (listed)", listed),
        ],
        over,
    ))
}

/// A one-line summary for the replay.
pub fn summary(checked: &Checked) -> String {
    let doors: Vec<String> = checked
        .doors
        .iter()
        .map(|(name, d)| {
            format!(
                "{name}: helpers {} candidates {} partial {}; read {} decoded {} emulated {} peak {} cpu {:?}",
                d.answered.0,
                d.answered.1,
                d.answered.2,
                d.work.bytes_read,
                d.work.decoded,
                d.work.emulated,
                d.usage.peak,
                d.cpu
            )
        })
        .collect();
    format!("held {}; {}", checked.held, doors.join("; "))
}
