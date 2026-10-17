//! The pointer-table scan's allocation and work are bounded, not only its
//! answer (wave 6 Task 6b, fix round 1: review C-1 and I-1).
//!
//! * **C-1** — one function of many dispatch sites, each bounded at 65,535
//!   and reading the same 512 KiB table: before the fix every site kept
//!   its own copy of the table (256 sites, 128 MiB; the per-function decode
//!   cap admitted about 43,000 sites, some 21 GiB from a file under 2 MiB).
//!   Now a table read by many sites is one table with the sites listed, and
//!   every slot held is charged against
//!   `MAX_POINTER_TABLE_SLOTS_PER_IMAGE` **before** it is allocated. A
//!   counting global allocator measures the peak of the scan itself.
//! * **I-1** — one function of many sites whose base register is never
//!   written: before the fix every site walked the whole function for its
//!   writers (1,000 sites 0.9 s, 8,000 sites 55 s in the review). Now each
//!   function is decoded once and indexed, and the time per site does not
//!   grow with the function. A guard on the calling thread's CPU clock holds it.
//!
//! The tests in this binary share the counting allocator, so they take one
//! lock and run one at a time.

mod pe_fixture;

/// The calling thread's CPU clock (task GATEFLAKE-A).
mod thread_clock;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use iced_x86::code_asm::*;
use iced_x86::{BlockEncoderOptions, Code, Instruction, MemoryOperand};
use pe_fixture::{PREFERRED_BASE_64, Section, build_exception_blob, write64};
use rdex::pe_image::PeImage;
use rdex::pointer_tables::{self, PointerTablesError, TableShape};

/// Counts the bytes currently allocated, and the most since [`peak_of`] began.
struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// Allocations of exactly [`WATCHED`] bytes since [`allocations_of`] began.
static WATCHED: AtomicUsize = AtomicUsize::new(usize::MAX);
static WATCHED_HITS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded to `System` unchanged; the counters only
// observe the sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as received.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            if layout.size() == WATCHED.load(Ordering::Relaxed) {
                WATCHED_HITS.fetch_add(1, Ordering::Relaxed);
            }
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded as received.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded as received.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size == WATCHED.load(Ordering::Relaxed) {
                WATCHED_HITS.fetch_add(1, Ordering::Relaxed);
            }
            if new_size >= layout.size() {
                let grow = new_size - layout.size();
                let now = CURRENT.fetch_add(grow, Ordering::Relaxed) + grow;
                PEAK.fetch_max(now, Ordering::Relaxed);
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// One test at a time: the allocator's counters are the process's.
static SERIAL: Mutex<()> = Mutex::new(());

/// The bytes allocated at the peak of `f`, above what was allocated when it
/// started.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let start = CURRENT.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    let out = f();
    (out, PEAK.load(Ordering::Relaxed) - start)
}

/// How many allocations of exactly `size` bytes `f` made.
fn allocations_of<T>(size: usize, f: impl FnOnce() -> T) -> (T, usize) {
    WATCHED_HITS.store(0, Ordering::Relaxed);
    WATCHED.store(size, Ordering::Relaxed);
    let out = f();
    WATCHED.store(usize::MAX, Ordering::Relaxed);
    (out, WATCHED_HITS.load(Ordering::Relaxed))
}

const BASE: u64 = PREFERRED_BASE_64;
const TEXT: u32 = 0x1000;

fn lea_rip(a: &mut CodeAssembler, reg: iced_x86::Register, target: u64) {
    a.add_instruction(
        Instruction::with2(
            Code::Lea_r64_m,
            reg,
            MemoryOperand::with_base_displ_size(iced_x86::Register::RIP, target as i64, 8),
        )
        .unwrap(),
    )
    .unwrap();
}

/// The number of entries each site's bound admits.
const ENTRIES: usize = 65_536;

/// One `RUNTIME_FUNCTION` holding `sites` dispatches `cmp ecx, 0FFFFh; ja
/// next; lea rdx, [rip+T]; jmp [rdx+rcx*8]` over one 512 KiB `Absolute64`
/// table whose entries are all the function's `ret`: every site's table is
/// valid, and every site reads the same one.
fn many_sites(sites: usize) -> (Vec<u8>, u64) {
    many_sites_bounded(sites, |_| 0xFFFF)
}

/// [`many_sites`] with site `k` bounding its index at `bound(k)`.
fn many_sites_bounded(sites: usize, bound: impl Fn(usize) -> u32) -> (Vec<u8>, u64) {
    let code_room: u32 = 0x40000;
    let rdata_rva: u32 = TEXT + code_room;
    let table: u64 = BASE + u64::from(rdata_rva) + 0x1000;
    let mut a = CodeAssembler::new(64).unwrap();
    let mut entry = a.create_label();
    let mut ret_label = a.create_label();
    let mut end = a.create_label();
    a.set_label(&mut entry).unwrap();
    a.sub(rsp, 0x28).unwrap();
    for k in 0..sites {
        let mut next = a.create_label();
        a.cmp(ecx, bound(k)).unwrap();
        a.ja(next).unwrap();
        lea_rip(&mut a, iced_x86::Register::RDX, table);
        a.jmp(qword_ptr(rdx + rcx * 8)).unwrap();
        a.set_label(&mut next).unwrap();
        a.nop().unwrap();
    }
    a.set_label(&mut ret_label).unwrap();
    a.add(rsp, 0x28).unwrap();
    a.ret().unwrap();
    a.set_label(&mut end).unwrap();
    a.int3().unwrap();
    let r = a
        .assemble_options(
            BASE + u64::from(TEXT),
            BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )
        .unwrap();
    let code = r.inner.code_buffer.clone();
    assert!(code.len() < code_room as usize);
    let ret_va = r.label_ip(&ret_label).unwrap();
    let mut rdata = vec![0u8; 0x1000 + ENTRIES * 8 + 0x100];
    rdata[0x800] = 1;
    for i in 0..ENTRIES {
        write64(&mut rdata, 0x1000 + 8 * i, ret_va);
    }
    let e0 = (r.label_ip(&entry).unwrap() - BASE) as u32;
    let e1 = (r.label_ip(&end).unwrap() - BASE) as u32;
    let pdata_rva = rdata_rva + ((rdata.len() as u32 + 0xFFF) & !0xFFF);
    let file = pe_fixture::Fixture::x64()
        .size_of_image(pdata_rva + 0x1000)
        .section(Section::new(".text", TEXT, 0x6000_0020, code))
        .section(Section::new(".rdata", rdata_rva, 0x4000_0040, rdata))
        .exception_directory(
            pdata_rva,
            &build_exception_blob(&[(e0, e1, rdata_rva + 0x800)]),
        )
        .build();
    (file, table)
}

/// The scan's own peak, in bytes, for any number of sites over one table:
/// the table held once (512 KiB), one site's transient read of it (512
/// KiB), the decoded function and its index, and the image view. Measured
/// 2026-09-22 (debug build): 1,481 KiB at 16 sites, 1,788 KiB at 1,000;
/// the bound is set above the measurement and far below one copy per site
/// (1,000 sites would be 500 MiB).
const PEAK_BOUND: usize = 4 << 20;

#[test]
fn many_sites_over_one_table_hold_it_once_and_the_peak_is_bounded() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut peaks = Vec::new();
    for sites in [16usize, 1_000] {
        let (file, table_va) = many_sites(sites);
        let image = PeImage::load(&file).unwrap();
        let ((tables, _), peak) =
            peak_of(|| pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap());
        let jumps: Vec<_> = tables
            .iter()
            .filter(|t| matches!(t.shape, TableShape::JumpTable { .. }))
            .collect();
        let slots: usize = tables.iter().map(|t| t.slots.len()).sum();
        eprintln!(
            "{sites} sites: {} jump table(s), {slots} slots held, peak {} KiB",
            jumps.len(),
            peak >> 10
        );
        assert_eq!(jumps.len(), 1, "{sites} sites read one table: one table");
        assert_eq!(jumps[0].va, table_va);
        let TableShape::JumpTable { sites: read_by, .. } = &jumps[0].shape else {
            unreachable!()
        };
        assert_eq!(
            read_by.len(),
            sites,
            "every site is listed on the one table"
        );
        assert_eq!(jumps[0].slots.len(), ENTRIES);
        assert!(
            peak < PEAK_BOUND,
            "{sites} sites: the scan peaked at {} KiB, above the bound {} KiB",
            peak >> 10,
            PEAK_BOUND >> 10
        );
        peaks.push(peak);
    }
    // Sixty times the sites, not sixty times the memory: what grows is the
    // decoded code and the site list, a few hundred bytes a site.
    assert!(
        peaks[1] < peaks[0] + (4 << 20),
        "the peak grew from {} KiB to {} KiB with the sites",
        peaks[0] >> 10,
        peaks[1] >> 10
    );
}

/// Above the image's slot ceiling the image is refused whole, by name,
/// before the slots are allocated — through the test door that lowers the
/// ceiling (the real one takes 32 MiB of pointers to reach).
#[test]
fn the_image_slot_ceiling_refuses_by_name_before_allocating() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (file, _) = many_sites(4);
    let image = PeImage::load(&file).unwrap();
    let (result, peak) =
        peak_of(|| pointer_tables::pointer_tables_with_budgets(&image, &[], u64::MAX, ENTRIES - 1));
    let error = result.expect_err("65,536 slots above a ceiling of 65,535");
    assert!(
        matches!(
            error,
            PointerTablesError::TooManySlots {
                count: ENTRIES,
                cap
            } if cap == ENTRIES - 1
        ),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(
        message.contains("MAX_POINTER_TABLE_SLOTS_PER_IMAGE")
            && message.contains("refused before they were allocated"),
        "{message}"
    );
    eprintln!("refused, peak {} KiB: {message}", peak >> 10);
    // The slots were never allocated: the table's own vector (65,536
    // words, 512 KiB exactly) is allocated when the table is held, and not
    // when it is refused.
    let table_bytes = ENTRIES * 8;
    let (_, refused) = allocations_of(table_bytes, || {
        pointer_tables::pointer_tables_with_budgets(&image, &[], u64::MAX, ENTRIES - 1)
    });
    let (_, held) = allocations_of(table_bytes, || {
        pointer_tables::pointer_tables_with_budgets(&image, &[], u64::MAX, ENTRIES).unwrap()
    });
    eprintln!("allocations of {table_bytes} bytes: refused {refused}, held {held}");
    assert!(
        refused == 0 && held >= 1,
        "allocations of the table's {table_bytes} bytes: {refused} when refused, {held} when held: the refusal did not come before the slots were allocated"
    );
}

/// `sites` dispatches `mov eax, [rbx+rcx*4+d]; add rax, rbx; jmp rax` in
/// one function, `rbx` never written: every site asks where `rbx` was
/// written, which before the fix walked the whole function each time.
fn unwritten_base(sites: usize) -> Vec<u8> {
    let code_room: u32 = 0x80000;
    let rdata_rva: u32 = TEXT + code_room;
    let mut a = CodeAssembler::new(64).unwrap();
    let mut entry = a.create_label();
    let mut end = a.create_label();
    a.set_label(&mut entry).unwrap();
    for _ in 0..sites {
        a.mov(eax, dword_ptr(rbx + rcx * 4 + (rdata_rva as i32 + 0x100)))
            .unwrap();
        a.add(rax, rbx).unwrap();
        a.jmp(rax).unwrap();
    }
    a.set_label(&mut end).unwrap();
    a.ret().unwrap();
    let r = a
        .assemble_options(
            BASE + u64::from(TEXT),
            BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )
        .unwrap();
    let code = r.inner.code_buffer.clone();
    assert!(code.len() < code_room as usize, "{}", code.len());
    let mut rdata = vec![0u8; 0x1000];
    rdata[0x800] = 1;
    let e0 = (r.label_ip(&entry).unwrap() - BASE) as u32;
    let e1 = (r.label_ip(&end).unwrap() - BASE) as u32 + 1;
    let pdata_rva = rdata_rva + 0x1000;
    pe_fixture::Fixture::x64()
        .size_of_image(pdata_rva + 0x1000)
        .section(Section::new(".text", TEXT, 0x6000_0020, code))
        .section(Section::new(".rdata", rdata_rva, 0x4000_0040, rdata))
        .exception_directory(
            pdata_rva,
            &build_exception_blob(&[(e0, e1, rdata_rva + 0x800)]),
        )
        .build()
}

/// The guard on 8,000 sites in one function (debug build). Measured
/// 2026-09-22 on the wall clock: 5.5 ms for 1,000 sites, 32 ms for 8,000;
/// the guard is far below the 55 s the review measured before the fix.
///
/// Judged on the calling thread's CPU time since task GATEFLAKE-A: the scan
/// runs on that thread (no rayon in `pointer_tables`), so the CPU clock
/// holds all of its work and none of a busy host's descheduling, which the
/// wall clock counted against the code.
const EIGHT_THOUSAND_SITES_GUARD: Duration = Duration::from_secs(2);

/// The two function sizes the growth is read between: eight times the sites.
const GROWTH_SITES: [usize; 2] = [1_000, 8_000];

/// Linear work is about eight times the cycles, quadratic sixty-four; solo
/// the judged figure is 7.1-7.7x (fix rounds 1 and 2: least of each size
/// after a warm-up pair; the fixed cost of the scan is in the 1,000).
const GROWTH_LIMIT: u64 = 16;

/// How many pairs of readings [`growth`] judges (task GATELOCK, ticket
/// FLAKE-BUDGET; fix round 1, I1).
///
/// One reading of each size was the instrument until 2026-10-16, when it
/// read 16.1x beside a second gate. The thread's cycle clock (GATEFLAKE-A)
/// keeps descheduled time out, but not a *slower* thread: a sibling on the
/// other hyperthread of the core, a core clock that moved (the counter is
/// the invariant TSC), cache lines another process evicted. All of these
/// only ever *add* ticks to a reading, so the least reading of a size is
/// the best estimate of that size's work.
///
/// **The first pair is not judged.** It is the first scan in the process,
/// and its 1,000-site reading is 1.4-1.8x the warm ones (the review's seven
/// runs; this file's own sweep in the round's report). A ratio judged on a
/// *pair* goes down when noise lands on its denominator, so a judge that
/// takes the least pair ratio selects for exactly that noise: it picked the
/// cold pair in 6 of 7 runs and let a regression at 1.4x the limit through
/// (`the_per_site_bound_goes_red_just_above_the_limit`, red on that judge).
///
/// **The verdict is least(8,000) / least(1,000)** over the judged pairs:
/// each size's work, each with the host's additions taken out as far as
/// several readings can. Solo it read 7.07-7.62x over 35 runs (fix round 1)
/// and 7.51-7.69x in the re-review's three; the report has the
/// distributions solo and loaded, and the median pair ratio beside it.
const GROWTH_SAMPLES: usize = 5;

/// The pairs taken first and not judged: the process's first scans.
const GROWTH_WARMUP: usize = 1;

/// What [`growth`] measured.
struct Growth {
    /// Pairs taken and discarded as warm-up: the floor and ceiling is
    /// [`GROWTH_WARMUP`].
    warmups: usize,
    /// The judged 1,000-site readings, in the cycle clock's own units: the
    /// floor is [`GROWTH_SAMPLES`].
    small: Vec<u64>,
    /// The judged 8,000-site readings, likewise.
    large: Vec<u64>,
    /// The judged 8,000-site readings' CPU time, for the guard.
    large_cpu: Vec<Duration>,
    /// Judged readings whose clock did not advance: they measured nothing.
    /// Capped at none.
    unmeasured: usize,
}

/// The per-site work of the scan over [`GROWTH_SITES`]: [`GROWTH_WARMUP`]
/// pairs discarded, then [`GROWTH_SAMPLES`] pairs kept, each 1,000 sites
/// then 8,000, with `extra(sites)` run inside each reading — nothing in the
/// real test, a cost of the caller's choosing in the tests that hold the
/// bound to biting.
fn growth(extra: impl Fn(usize)) -> Growth {
    let images: Vec<Vec<u8>> = GROWTH_SITES.iter().map(|&s| unwritten_base(s)).collect();
    let mut found = Growth {
        warmups: 0,
        small: Vec::new(),
        large: Vec::new(),
        large_cpu: Vec::new(),
        unmeasured: 0,
    };
    for round in 0..GROWTH_WARMUP + GROWTH_SAMPLES {
        let judged = round >= GROWTH_WARMUP;
        for (k, &sites) in GROWTH_SITES.iter().enumerate() {
            let image = PeImage::load(&images[k]).unwrap();
            let clock = thread_clock::Stopwatch::start();
            let (_, diagnostics) =
                pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
            extra(sites);
            let (on_cpu, spent, wall) = (clock.cpu(), clock.cycles(), clock.wall());
            let tag = if judged { "" } else { " (warm-up, not judged)" };
            eprintln!(
                "{sites} sites: {on_cpu:?} on this thread's CPU, {spent} cycles, {wall:?} wall{tag}"
            );
            assert!(
                !diagnostics.by_code("PE0064").is_empty(),
                "the scan ran to its summary"
            );
            if !judged {
                continue;
            }
            if spent == 0 {
                found.unmeasured += 1;
                continue;
            }
            if k == 0 {
                found.small.push(spent);
            } else {
                found.large.push(spent);
                found.large_cpu.push(on_cpu);
            }
        }
        if !judged {
            found.warmups += 1;
        }
    }
    found
}

impl Growth {
    /// least(8,000) / least(1,000): the judged ratio.
    fn least_ratio(&self) -> Option<(u64, u64, f64)> {
        let small = *self.small.iter().min()?;
        let large = *self.large.iter().min()?;
        Some((small, large, large as f64 / small as f64))
    }

    /// The median of the judged pairs' ratios: printed for comparison.
    fn median_pair_ratio(&self) -> Option<f64> {
        let mut ratios: Vec<f64> = self
            .small
            .iter()
            .zip(&self.large)
            .map(|(&s, &l)| l as f64 / s as f64)
            .collect();
        ratios.sort_by(f64::total_cmp);
        ratios.get(ratios.len() / 2).copied()
    }
}

/// The verdict on a [`Growth`]: `Err` naming what is wrong. Each floor is
/// held to failing by `every_floor_of_the_growth_verdict_can_fail`.
fn growth_verdict(g: &Growth) -> Result<(), String> {
    if g.warmups != GROWTH_WARMUP {
        return Err(format!(
            "{} warm-up pair(s) discarded, not {GROWTH_WARMUP}: the first scan in the process would be judged",
            g.warmups
        ));
    }
    if g.unmeasured > 0 {
        return Err(format!(
            "{} reading(s) of the thread's cycle clock did not advance: nothing was measured",
            g.unmeasured
        ));
    }
    if g.small.len() < GROWTH_SAMPLES || g.large.len() < GROWTH_SAMPLES {
        return Err(format!(
            "{} and {} judged readings of {GROWTH_SITES:?} sites, below the floor of {GROWTH_SAMPLES} each",
            g.small.len(),
            g.large.len()
        ));
    }
    let Some((small, large, ratio)) = g.least_ratio() else {
        unreachable!("the floor above holds both sizes non-empty");
    };
    if large >= small.saturating_mul(GROWTH_LIMIT) {
        return Err(format!(
            "1,000 sites {small} cycles, 8,000 sites {large} cycles of this thread (the least of {GROWTH_SAMPLES} judged readings each, after {GROWTH_WARMUP} warm-up pair), {ratio:.1}x against {GROWTH_LIMIT}x: the work grew faster than the sites"
        ));
    }
    let least_cpu = g.large_cpu.iter().min().copied().unwrap_or(Duration::MAX);
    if least_cpu >= EIGHT_THOUSAND_SITES_GUARD {
        return Err(format!(
            "8,000 sites took at least {least_cpu:?} of this thread's CPU, above the guard {EIGHT_THOUSAND_SITES_GUARD:?}"
        ));
    }
    Ok(())
}

#[test]
fn the_work_per_site_does_not_grow_with_the_function() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let g = growth(|_| {});
    if let Some((small, large, ratio)) = g.least_ratio() {
        eprintln!(
            "least of {GROWTH_SAMPLES} judged: {small} and {large} cycles, ratio {ratio:.2}; median pair ratio {:.2}",
            g.median_pair_ratio().unwrap_or(f64::NAN)
        );
    }
    // Eight times the sites: linear work is about eight times the cycles,
    // quadratic sixty-four. On the thread's cycle clock (task GATEFLAKE-A),
    // which does not count the time the host held the thread off, and on
    // the least reading of each size after a warm-up pair (GATELOCK fix
    // round 1), which takes out what a busy host added to each.
    if let Err(why) = growth_verdict(&g) {
        panic!("{why}");
    }
}

/// Fix round 1 (review M7): every floor of the verdict can fail, each red
/// for its own reason, on a measurement built to break it — and the same
/// measurement unbroken is green, so the floors are not red by accident.
#[test]
fn every_floor_of_the_growth_verdict_can_fail() {
    let good = || Growth {
        warmups: GROWTH_WARMUP,
        small: vec![14_000_000; GROWTH_SAMPLES],
        large: vec![105_000_000; GROWTH_SAMPLES],
        large_cpu: vec![Duration::from_millis(50); GROWTH_SAMPLES],
        unmeasured: 0,
    };
    assert_eq!(growth_verdict(&good()), Ok(()));
    let red = |g: Growth, why: &str| {
        let verdict = growth_verdict(&g);
        eprintln!("{why}: {verdict:?}");
        let message = verdict.expect_err(why);
        assert!(message.contains(why), "{message}");
    };
    red(
        Growth {
            warmups: 0,
            ..good()
        },
        "warm-up pair(s) discarded",
    );
    red(
        Growth {
            unmeasured: 1,
            ..good()
        },
        "did not advance",
    );
    let mut short = good();
    short.small.pop();
    red(short, "below the floor of 5 each");
    let mut short = good();
    short.large.pop();
    short.large_cpu.pop();
    red(short, "below the floor of 5 each");
    let mut grown = good();
    grown
        .large
        .iter_mut()
        .for_each(|l| *l = 14_000_000 * GROWTH_LIMIT);
    red(grown, "the work grew faster than the sites");
    red(
        Growth {
            large_cpu: vec![EIGHT_THOUSAND_SITES_GUARD; GROWTH_SAMPLES],
            ..good()
        },
        "above the guard",
    );
}

/// The scan of an 8,000-site function made again `sites / 2,000` times
/// inside the reading — none at 1,000 sites, four times at 8,000 — so each
/// site of the larger function costs five times what a site of the smaller
/// one does: the work per site grows with the function, by a factor that
/// reads about five times the warm ratio (7.1-7.6x), so about 36x. The
/// injected cost is the scan's own, so it moves with the host exactly as
/// the work it imitates does.
///
/// Why five and not three (fix round 2, m3): the judge's own low bias under
/// heavy load reaches about 0.69x of its median (the real test's loaded
/// minimum 4.97 against a median of 7.17, fix round 1), and three times the
/// per-site cost (about 22x) scaled by that is 17x — a 7 % margin, so a
/// loaded host could have turned this test red for load, the class of red
/// this task removes. Five times keeps the worst loaded reading at least
/// about 1.5x above the limit; the figures are in the round's report.
fn rescan_per_two_thousand_sites(big: &[u8]) -> impl Fn(usize) + '_ {
    move |sites| {
        for _ in 0..sites / 2_000 {
            let image = PeImage::load(big).unwrap();
            std::hint::black_box(
                pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap(),
            );
        }
    }
}

/// I1: a regression above the limit — each site of the 8,000-site function
/// costing five times a site of the 1,000-site one, about 36x (three times,
/// about 22x, in fix round 1; raised in round 2, m3) — reads red through
/// the production judge. It replaces a `2 × sites²` busy
/// loop that read about 40x: a bound shown to bite only far above itself
/// says nothing about the range a biased judge lets through, and the
/// least-pair judge before fix round 1 read the three-times regression
/// green 5 times in 5 (it judged the cold pair, 14.8x). A gross regression still reads
/// red: reverting the I-1 fix by hand read 57.0x on 2026-10-17 (that
/// mutant is not kept).
#[test]
fn the_per_site_bound_goes_red_just_above_the_limit() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let big = unwritten_base(8_000);
    let g = growth(rescan_per_two_thousand_sites(&big));
    let verdict = growth_verdict(&g);
    eprintln!("with five times the work per site at 8,000 sites: {verdict:?}");
    let why = verdict.expect_err("a per-site cost five times larger at 8,000 sites must read red");
    assert!(
        why.contains("the work grew faster than the sites"),
        "red for the growth, not for another reason: {why}"
    );
}

/// The table entries the scan decoded, from its summary (`PE0064`).
fn entries_read(diagnostics: &rdex::diagnostics::Diagnostics) -> u64 {
    let summary = diagnostics.by_code("PE0064")[0].to_string();
    let (before, _) = summary
        .split_once(" table entr(ies) read to check or hold them")
        .unwrap_or_else(|| panic!("the summary states no table entries read: {summary}"));
    before
        .rsplit(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no count before the entries read: {summary}"))
}

/// Review C-1, the work half (fix rounds 2 and 3): many dispatches over one
/// table read and check it once per `(table, kind, extent)`, whatever order
/// their bounds come in. Each entry is decoded at most twice — once to hold
/// it to the function, once to hold it as a target — so 4,000 sites over a
/// 65,536-entry table decode at most 131,072 entries, counted by the scan
/// itself rather than timed. Before fix round 3 a site whose bound was one
/// above the last one checked re-read the whole table: rising bounds cost
/// about 18 ms a site (4,000 sites 75 s in the re-review, debug build).
#[test]
fn many_sites_over_one_table_read_it_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const SITES: usize = 4_000;
    let top = 0xFFFFu32;
    let low = top - (SITES as u32 - 1);
    let orders: [(&str, &dyn Fn(usize) -> u32); 3] = [
        ("equal", &|_| top),
        ("rising", &|k| low + k as u32),
        ("falling", &|k| top - k as u32),
    ];
    for (order, bound) in orders {
        let (file, _) = many_sites_bounded(SITES, bound);
        let image = PeImage::load(&file).unwrap();
        let started = Instant::now();
        let (tables, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
        let elapsed = started.elapsed();
        let sites: usize = tables
            .iter()
            .map(|t| match &t.shape {
                TableShape::JumpTable { sites, .. } => sites.len(),
                _ => 0,
            })
            .sum();
        let read = entries_read(&diagnostics);
        eprintln!(
            "{SITES} sites, {order} bounds: {sites} sites held, {read} table entries read, {elapsed:?}"
        );
        assert_eq!(sites, SITES, "{order} bounds");
        // The count is taken at each decode (fix round 4, re-review 3 M-2),
        // so an over-read on either half shows here first.
        assert!(
            read <= 2 * ENTRIES as u64,
            "{SITES} sites with {order} bounds read {read} table entries, more than twice the table's {ENTRIES}: a site re-read what an earlier site of the same function had already checked"
        );
        let held: usize = tables.iter().map(|t| t.slots.len()).sum();
        assert_eq!(
            held, ENTRIES,
            "{order} bounds: the table is held whole, once"
        );
    }
}

/// `functions` `RUNTIME_FUNCTION`s, each `cmp ecx, 0FFFFh; ja; lea rdx,
/// [rip+T]; jmp [rdx+rcx*8]` over one shared 65,536-entry `Absolute64`
/// table of 65,535 null entries and a last word outside every function:
/// each function reads the whole table and is refused by it, so no slot is
/// ever held or charged.
fn many_functions_over_one_refused_table(functions: usize) -> Vec<u8> {
    let code_room: u32 = 0x40000;
    let rdata_rva: u32 = TEXT + code_room;
    let table: u64 = BASE + u64::from(rdata_rva) + 0x1000;
    let mut a = CodeAssembler::new(64).unwrap();
    let mut spans = Vec::new();
    for _ in 0..functions {
        let mut entry = a.create_label();
        let mut next = a.create_label();
        let mut end = a.create_label();
        a.set_label(&mut entry).unwrap();
        a.sub(rsp, 0x28).unwrap();
        a.cmp(ecx, 0xFFFF).unwrap();
        a.ja(next).unwrap();
        lea_rip(&mut a, iced_x86::Register::RDX, table);
        a.jmp(qword_ptr(rdx + rcx * 8)).unwrap();
        a.set_label(&mut next).unwrap();
        a.add(rsp, 0x28).unwrap();
        a.ret().unwrap();
        a.set_label(&mut end).unwrap();
        a.int3().unwrap();
        spans.push((entry, end));
    }
    let r = a
        .assemble_options(
            BASE + u64::from(TEXT),
            BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )
        .unwrap();
    let code = r.inner.code_buffer.clone();
    assert!(code.len() < code_room as usize, "{}", code.len());
    let mut rdata = vec![0u8; 0x1000 + ENTRIES * 8 + 0x100];
    rdata[0x800] = 1;
    // In the headers: outside every function.
    write64(&mut rdata, 0x1000 + 8 * (ENTRIES - 1), BASE + 0x10);
    let pdata: Vec<(u32, u32, u32)> = spans
        .iter()
        .map(|(e, n)| {
            (
                (r.label_ip(e).unwrap() - BASE) as u32,
                (r.label_ip(n).unwrap() - BASE) as u32,
                rdata_rva + 0x800,
            )
        })
        .collect();
    let pdata_rva = rdata_rva + ((rdata.len() as u32 + 0xFFF) & !0xFFF);
    let pdata_len = (pdata.len() as u32 * 12 + 0xFFF) & !0xFFF;
    pe_fixture::Fixture::x64()
        .size_of_image(pdata_rva + pdata_len)
        .section(Section::new(".text", TEXT, 0x6000_0020, code))
        .section(Section::new(".rdata", rdata_rva, 0x4000_0040, rdata))
        .exception_directory(pdata_rva, &build_exception_blob(&pdata))
        .build()
}

/// Re-review 3, N-1: the work is bounded per image, not only per function.
/// Refused tables hold no slot, so the slot budget never sees them, and the
/// per-`(table, kind, extent)` check is per function: 300 functions over one
/// refused 65,536-entry table would decode 19,660,800 entries (the
/// re-review's 16,000 in a 1.19 MB file, 1,048,576,000). Every decode is
/// charged against `MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE` (2^24) before it
/// is made: 256 functions are read and refused, the 44 after them are not
/// read, `PE0063` says so once, and the count stops at the ceiling.
#[test]
fn many_functions_over_one_refused_table_stop_at_the_image_read_budget() {
    use rdex::limits::MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const FUNCTIONS: usize = 300;
    let file = many_functions_over_one_refused_table(FUNCTIONS);
    let image = PeImage::load(&file).unwrap();
    let started = Instant::now();
    let (tables, diagnostics) =
        pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
    let elapsed = started.elapsed();
    let read = entries_read(&diagnostics);
    // The sink keeps 64 notes per code; the summary has the exact count.
    let summary = diagnostics.by_code("PE0064")[0].to_string();
    let refused: usize = summary
        .split_once(" decoded table(s) refused")
        .and_then(|(before, _)| before.rsplit(' ').next()?.parse().ok())
        .unwrap_or_else(|| panic!("no refusal count in the summary: {summary}"));
    eprintln!(
        "{FUNCTIONS} functions over one refused table ({} bytes): {read} entries read, {refused} refused, {elapsed:?}",
        file.len()
    );
    assert!(
        !tables
            .iter()
            .any(|t| matches!(t.shape, TableShape::JumpTable { .. })),
        "every function's site is refused by the table's last word"
    );
    assert!(
        read <= MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE,
        "{read} table entries read, above MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE ({MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE}): the image's read work is not bounded"
    );
    let per_function = ENTRIES as u64;
    let read_whole = (MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE / per_function) as usize;
    assert_eq!(read, read_whole as u64 * per_function);
    assert_eq!(refused, read_whole, "{summary}");
    let unread = FUNCTIONS - read_whole;
    assert!(
        diagnostics.by_code("PE0063").iter().any(|d| d
            .message
            .contains("MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE")
            && d.message
                .contains(&format!("{unread} dispatch site(s) after it were not read"))),
        "the read budget is named, with the {unread} sites it stopped:\n{diagnostics}"
    );
}

/// The bytes of a byte-index table the byte-indexed dispatches below read.
const INDEX_BYTES: usize = 65_536;

/// One `RUNTIME_FUNCTION` of `sites` MSVC byte-indexed dispatches, each
/// `cmp ecx, 0FFFFh; ja; lea rdx, [rip+base]; movzx eax, byte [rdx+rcx+I];
/// mov eax, [rdx+rax*4+T]; add rax, rdx; jmp rax` over one 65,536-byte
/// index table of zeros and a one-entry RVA table naming the function's
/// `ret`. Every site reads the whole index table (it is read per site, not
/// cached), so each costs 65,536 index bytes. Returns the file and the
/// function as a `RUNTIME_FUNCTION`.
fn byte_indexed_sites(sites: usize) -> (Vec<u8>, rdex::PeRuntimeFunction) {
    let code_room: u32 = 0x40000;
    let rdata_rva: u32 = TEXT + code_room;
    let index_rva = rdata_rva + 0x1000;
    let table_rva = index_rva + INDEX_BYTES as u32;
    let mut a = CodeAssembler::new(64).unwrap();
    let mut entry = a.create_label();
    let mut ret_label = a.create_label();
    let mut end = a.create_label();
    a.set_label(&mut entry).unwrap();
    a.sub(rsp, 0x28).unwrap();
    for _ in 0..sites {
        let mut next = a.create_label();
        a.cmp(ecx, 0xFFFF).unwrap();
        a.ja(next).unwrap();
        lea_rip(&mut a, iced_x86::Register::RDX, BASE);
        a.movzx(eax, byte_ptr(rdx + rcx + index_rva as i32))
            .unwrap();
        a.mov(eax, dword_ptr(rdx + rax * 4 + table_rva as i32))
            .unwrap();
        a.add(rax, rdx).unwrap();
        a.jmp(rax).unwrap();
        a.set_label(&mut next).unwrap();
        a.nop().unwrap();
    }
    a.set_label(&mut ret_label).unwrap();
    a.add(rsp, 0x28).unwrap();
    a.ret().unwrap();
    a.set_label(&mut end).unwrap();
    a.int3().unwrap();
    let r = a
        .assemble_options(
            BASE + u64::from(TEXT),
            BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )
        .unwrap();
    let code = r.inner.code_buffer.clone();
    assert!(code.len() < code_room as usize, "{}", code.len());
    let ret_rva = (r.label_ip(&ret_label).unwrap() - BASE) as u32;
    let mut rdata = vec![0u8; 0x1000 + INDEX_BYTES + 0x100];
    rdata[0x800] = 1;
    let at = 0x1000 + INDEX_BYTES;
    rdata[at..at + 4].copy_from_slice(&ret_rva.to_le_bytes());
    let e0 = (r.label_ip(&entry).unwrap() - BASE) as u32;
    let e1 = (r.label_ip(&end).unwrap() - BASE) as u32;
    let pdata_rva = rdata_rva + ((rdata.len() as u32 + 0xFFF) & !0xFFF);
    let file = pe_fixture::Fixture::x64()
        .size_of_image(pdata_rva + 0x1000)
        .section(Section::new(".text", TEXT, 0x6000_0020, code))
        .section(Section::new(".rdata", rdata_rva, 0x4000_0040, rdata))
        .exception_directory(
            pdata_rva,
            &build_exception_blob(&[(e0, e1, rdata_rva + 0x800)]),
        )
        .build();
    let function = rdex::PeRuntimeFunction::from_bytes(
        &[
            e0.to_le_bytes(),
            e1.to_le_bytes(),
            (rdata_rva + 0x800).to_le_bytes(),
        ]
        .concat()
        .try_into()
        .unwrap(),
    );
    (file, function)
}

/// The sites a `PE0063` for the read budget says were not read.
fn unread_sites(diagnostics: &rdex::diagnostics::Diagnostics) -> Option<usize> {
    diagnostics
        .by_code("PE0063")
        .iter()
        .find(|d| d.message.contains("MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE"))
        .and_then(|d| {
            let (before, _) = d
                .message
                .split_once(" dispatch site(s) after it were not read")?;
            before.rsplit(' ').next()?.parse().ok()
        })
}

/// Re-review 4, D-1: the index bytes a byte-indexed dispatch reads are
/// charged against `MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE` before they are
/// read. 300 sites over one 65,536-byte index table would read 19,660,800
/// index bytes (the re-review's 16,000 sites read 1,048,576,002 past the
/// ceiling with the charge dropped, and no `PE0063`). With it, 255 sites
/// are read — each 65,536 index bytes, the first also one entry checked and
/// one held — and the 45 after them are named, not read.
#[test]
fn byte_indexed_sites_stop_at_the_image_read_budget() {
    use rdex::limits::MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const SITES: usize = 300;
    let (file, _) = byte_indexed_sites(SITES);
    let image = PeImage::load(&file).unwrap();
    let (tables, diagnostics) =
        pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
    let read = entries_read(&diagnostics);
    let held: usize = tables
        .iter()
        .map(|t| match &t.shape {
            TableShape::JumpTable { sites, .. } => sites.len(),
            _ => 0,
        })
        .sum();
    eprintln!("{SITES} byte-indexed sites: {read} entries read, {held} sites held");
    assert!(
        read <= MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE,
        "{read} entries read by byte-indexed sites, above MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE ({MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE}): index bytes are not charged"
    );
    let read_whole = (MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE / INDEX_BYTES as u64 - 1) as usize;
    assert_eq!(held, read_whole, "the sites whose index bytes fit");
    assert_eq!(read, read_whole as u64 * INDEX_BYTES as u64 + 2);
    assert_eq!(
        unread_sites(&diagnostics),
        Some(SITES - read_whole),
        "{diagnostics}"
    );
}

/// Re-review 4, D-3: `jump_tables_in` charges the same budget and names it
/// the same way — one function of 300 byte-indexed sites asked for alone.
#[test]
fn jump_tables_in_names_the_read_budget() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const SITES: usize = 300;
    let (file, function) = byte_indexed_sites(SITES);
    let image = PeImage::load(&file).unwrap();
    let (tables, diagnostics) =
        pointer_tables::jump_tables_in_with_diagnostics(&image, &function).unwrap();
    let held: usize = tables
        .iter()
        .map(|t| match &t.shape {
            TableShape::JumpTable { sites, .. } => sites.len(),
            _ => 0,
        })
        .sum();
    assert!(held > 0, "{diagnostics}");
    assert_eq!(
        unread_sites(&diagnostics),
        Some(SITES - held),
        "jump_tables_in names the read budget it reached:\n{diagnostics}"
    );
}

/// `refused` functions over one refused 65,536-entry table (as in
/// [`many_functions_over_one_refused_table`]), then one function whose
/// `cmp ecx, last-1` dispatch reads a second, valid `Absolute64` table of
/// `last` entries naming its own `ret`.
fn refused_then_valid(refused: usize, last: usize) -> Vec<u8> {
    let code_room: u32 = 0x40000;
    let rdata_rva: u32 = TEXT + code_room;
    let refused_table: u64 = BASE + u64::from(rdata_rva) + 0x1000;
    let valid_table = refused_table + (ENTRIES * 8) as u64;
    let mut a = CodeAssembler::new(64).unwrap();
    let mut spans = Vec::new();
    let mut last_ret = a.create_label();
    for f in 0..=refused {
        let (table, bound) = if f < refused {
            (refused_table, 0xFFFF)
        } else {
            (valid_table, last as u32 - 1)
        };
        let mut entry = a.create_label();
        let mut next = a.create_label();
        let mut end = a.create_label();
        a.set_label(&mut entry).unwrap();
        a.sub(rsp, 0x28).unwrap();
        a.cmp(ecx, bound).unwrap();
        a.ja(next).unwrap();
        lea_rip(&mut a, iced_x86::Register::RDX, table);
        a.jmp(qword_ptr(rdx + rcx * 8)).unwrap();
        a.set_label(&mut next).unwrap();
        a.nop().unwrap();
        if f == refused {
            a.set_label(&mut last_ret).unwrap();
        }
        a.add(rsp, 0x28).unwrap();
        a.ret().unwrap();
        a.set_label(&mut end).unwrap();
        a.int3().unwrap();
        spans.push((entry, end));
    }
    let r = a
        .assemble_options(
            BASE + u64::from(TEXT),
            BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )
        .unwrap();
    let code = r.inner.code_buffer.clone();
    assert!(code.len() < code_room as usize, "{}", code.len());
    let ret_va = r.label_ip(&last_ret).unwrap();
    let mut rdata = vec![0u8; 0x1000 + 2 * ENTRIES * 8 + 0x100];
    rdata[0x800] = 1;
    // In the headers: outside every function.
    write64(&mut rdata, 0x1000 + 8 * (ENTRIES - 1), BASE + 0x10);
    for i in 0..last {
        write64(&mut rdata, 0x1000 + 8 * ENTRIES + 8 * i, ret_va);
    }
    let pdata: Vec<(u32, u32, u32)> = spans
        .iter()
        .map(|(e, n)| {
            (
                (r.label_ip(e).unwrap() - BASE) as u32,
                (r.label_ip(n).unwrap() - BASE) as u32,
                rdata_rva + 0x800,
            )
        })
        .collect();
    let pdata_rva = rdata_rva + ((rdata.len() as u32 + 0xFFF) & !0xFFF);
    let pdata_len = (pdata.len() as u32 * 12 + 0xFFF) & !0xFFF;
    pe_fixture::Fixture::x64()
        .size_of_image(pdata_rva + pdata_len)
        .section(Section::new(".text", TEXT, 0x6000_0020, code))
        .section(Section::new(".rdata", rdata_rva, 0x4000_0040, rdata))
        .exception_directory(pdata_rva, &build_exception_blob(&pdata))
        .build()
}

/// Re-review 4, D-1: the hold is charged before its entries are decoded,
/// like the check. 255 functions read and are refused by one 65,536-entry
/// table (16,711,680 entries checked); the last function's valid
/// 40,000-entry table fits the 65,536 left to check, but not to check and
/// hold (80,000). Its check is made and its hold is not: no table is held,
/// the count stays under the ceiling, and `PE0063` names the one site.
#[test]
fn a_hold_past_the_budget_is_not_read() {
    use rdex::limits::MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const REFUSED: usize = 255;
    const LAST: usize = 40_000;
    let file = refused_then_valid(REFUSED, LAST);
    let image = PeImage::load(&file).unwrap();
    let (tables, diagnostics) =
        pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
    let read = entries_read(&diagnostics);
    eprintln!("{REFUSED} refused functions then a {LAST}-entry table: {read} entries read");
    assert!(
        read <= MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE,
        "{read} entries read, above MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE ({MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE}): the hold is not charged"
    );
    assert_eq!(read, (REFUSED * ENTRIES + LAST) as u64, "checked, not held");
    assert!(
        !tables
            .iter()
            .any(|t| matches!(t.shape, TableShape::JumpTable { .. })),
        "the last table's hold did not fit the budget: it is not held"
    );
    assert_eq!(unread_sites(&diagnostics), Some(1), "{diagnostics}");
}

// ===========================================================================
// Task R13 (VectRE R13): overlapping `.pdata` entries
// ===========================================================================

/// The fuzz shape of VectRE's R13: a `.text` of `0x30000` bytes of small
/// functions (`sub rsp, 28h; mov eax, ecx; add rsp, 28h; ret` and `int3`
/// filler, 16 bytes each) and `entries` `RUNTIME_FUNCTION`s sorted by
/// `BeginAddress`, one every `0xB0` bytes, each running to `0x100` bytes
/// short of the end of `.text` — so each overlaps every one after it, and
/// their ranges add up to `entries` times most of the section. VectRE's
/// three `slow-unit-*` files are 245,768 bytes, 1,064 entries, 143 MB of
/// ranges; this is the same recipe (1,064 entries: 109 MB of ranges over a
/// 221,184-byte image).
fn overlapping_pdata(is_64: bool, entries: u32) -> Vec<u8> {
    overlapping_pdata_ending(is_64, entries, |_| TEXT + 0x30000 - 0x100)
}

/// [`overlapping_pdata`] with entry `i` (which begins at `TEXT + i × 0xB0`)
/// ending at `end(i)`.
fn overlapping_pdata_ending(is_64: bool, entries: u32, end: impl Fn(u32) -> u32) -> Vec<u8> {
    pdata_image(is_64, |_, unwind| {
        (0..entries)
            .map(|i| (TEXT + i * 0xB0, end(i), unwind))
            .collect()
    })
}

/// The `.text` of 0x30000 bytes of small functions, and the `.pdata` table
/// `entries(pdata_rva, unwind_rva)` builds (sorted by the caller; an
/// indirect entry names another by `pdata_rva + 12 × index | 1`). No table
/// on an x86 image or an empty list.
fn pdata_image(is_64: bool, entries: impl FnOnce(u32, u32) -> Vec<(u32, u32, u32)>) -> Vec<u8> {
    const TEXT_SIZE: u32 = 0x30000;
    let block: [u8; 16] = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0xC1, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC,
        0xCC,
    ];
    let code: Vec<u8> = block
        .iter()
        .copied()
        .cycle()
        .take(TEXT_SIZE as usize)
        .collect();
    let rdata_rva = TEXT + TEXT_SIZE;
    let mut rdata = vec![0u8; 0x1000];
    rdata[0x800] = 1;
    let pdata_rva = rdata_rva + 0x1000;
    let pdata = entries(pdata_rva, rdata_rva + 0x800);
    assert!(pdata.iter().all(|&(begin, end, _)| begin < end));
    assert!(pdata.windows(2).all(|w| w[0].0 < w[1].0), "sorted by begin");
    let pdata_len = (pdata.len() as u32 * 12 + 0xFFF) & !0xFFF;
    let fixture = if is_64 {
        pe_fixture::Fixture::x64()
    } else {
        pe_fixture::Fixture::x86()
    };
    let fixture = fixture
        .size_of_image(pdata_rva + pdata_len.max(0x1000))
        .section(Section::new(".text", TEXT, 0x6000_0020, code))
        .section(Section::new(".rdata", rdata_rva, 0x4000_0040, rdata));
    if is_64 && !pdata.is_empty() {
        fixture
            .exception_directory(pdata_rva, &build_exception_blob(&pdata))
            .build()
    } else {
        fixture.build()
    }
}

/// The review's shape (a) (R13 fix round 1, I-1): the fuzz shape of
/// `nested` entries, each followed by a 16-byte `RUNTIME_FUNCTION_INDIRECT`
/// fragment naming it — so every nested entry is a primary with a chain.
fn nested_with_fragments(nested: u32) -> Vec<u8> {
    let end = TEXT + 0x30000 - 0x100;
    pdata_image(true, |pdata_rva, unwind| {
        let mut entries = Vec::new();
        for i in 0..nested {
            let begin = TEXT + i * 0xB0;
            let index = entries.len() as u32;
            entries.push((begin, end, unwind));
            entries.push((begin + 0x10, begin + 0x20, (pdata_rva + 12 * index) | 1));
        }
        entries
    })
}

/// The review's shape (b): the fuzz shape of `nested` entries after the
/// first, each an indirect fragment of a 16-byte primary that follows it —
/// so every nested entry is a fragment, of a primary nested too.
fn nested_as_fragments(nested: u32) -> Vec<u8> {
    let end = TEXT + 0x30000 - 0x100;
    pdata_image(true, |pdata_rva, unwind| {
        let mut entries = vec![(TEXT, end, unwind)];
        for i in 1..nested {
            let begin = TEXT + i * 0xB0;
            let primary = entries.len() as u32 + 1;
            entries.push((begin, end, (pdata_rva + 12 * primary) | 1));
            entries.push((begin + 0x10, begin + 0x20, unwind));
        }
        entries
    })
}

/// The re-review's shape (c) (R13 fix round 2, I-2): the fuzz shape with the
/// outer entry `O` a `RUNTIME_FUNCTION_INDIRECT` fragment of the first
/// nested entry `N₁` — so `N₁` is nested in its own fragment, a cycle that
/// no other nested entry's walk passes through its own start.
fn nested_under_a_cycle(nested: u32) -> Vec<u8> {
    let end = TEXT + 0x30000 - 0x100;
    pdata_image(true, |pdata_rva, unwind| {
        (0..nested)
            .map(|i| {
                let unwind = if i == 0 { (pdata_rva + 12) | 1 } else { unwind };
                (TEXT + i * 0xB0, end, unwind)
            })
            .collect()
    })
}

/// The re-review's shape (d): the fuzz shape with `O` a fragment of `Q₁`,
/// and `links` pairs in the last 0x100 bytes of `.text` — `O_m` =
/// `(ob, ob+2)` a fragment of `Q_{m+1}`, `Q_m` = `(ob+1, ob+2)` nested in
/// `O_m` — so the nested entries reach their unit through a chain of
/// `links` "nested in, fragment of" steps, longer than any step limit.
fn nested_under_a_long_chain(nested: u32, links: u32) -> Vec<u8> {
    let end = TEXT + 0x30000 - 0x100;
    assert!(2 * links <= 0x100);
    pdata_image(true, |pdata_rva, unwind| {
        let q = |m: u32| nested + 2 * (m - 1) + 1;
        let mut entries: Vec<(u32, u32, u32)> = (0..nested)
            .map(|i| {
                let unwind = if i == 0 {
                    (pdata_rva + 12 * q(1)) | 1
                } else {
                    unwind
                };
                (TEXT + i * 0xB0, end, unwind)
            })
            .collect();
        for m in 1..=links {
            let ob = end + 2 * (m - 1);
            let o_unwind = if m < links {
                (pdata_rva + 12 * q(m + 1)) | 1
            } else {
                unwind
            };
            entries.push((ob, ob + 2, o_unwind));
            entries.push((ob + 1, ob + 2, unwind));
        }
        entries
    })
}

/// A shape aimed at the fold's resolution itself (R13 fix round 2): `pairs`
/// pairs of 4 bytes, `O_k = (b, b+4)` a fragment of `M_{k+1}` and
/// `M_k = (b+1, b+2)` nested in `O_k`, the last `O` a fragment of `M_0` —
/// one cycle through every pair, `2 × pairs` entries long.
fn one_long_cycle(pairs: u32) -> Vec<u8> {
    assert!(pairs * 4 <= 0x30000);
    pdata_image(true, |pdata_rva, unwind| {
        let m = |k: u32| 2 * (k % pairs) + 1;
        let mut entries = Vec::with_capacity(2 * pairs as usize);
        for k in 0..pairs {
            let b = TEXT + 4 * k;
            entries.push((b, b + 4, (pdata_rva + 12 * m(k + 1)) | 1));
            entries.push((b + 1, b + 2, unwind));
        }
        entries
    })
}

/// The second re-review's shapes (R13 fix round 3, I-3): the fuzz shape of
/// `nested` entries, each nested entry a `RUNTIME_FUNCTION_INDIRECT`
/// fragment of one 16-byte primary `P` in the tail of `.text` — and, with
/// `outer_too`, the outer entry `O` a fragment of `P` too (e); without, `O`
/// its own primary (f). Either way `P`'s one chain holds a thousand ranges
/// nested in each other.
fn nested_fragments_of_one_primary(nested: u32, outer_too: bool) -> Vec<u8> {
    let end = TEXT + 0x30000 - 0x100;
    pdata_image(true, |pdata_rva, unwind| {
        let to_p = (pdata_rva + 12 * nested) | 1;
        let mut entries: Vec<(u32, u32, u32)> = (0..nested)
            .map(|i| {
                let unwind = if i == 0 && !outer_too { unwind } else { to_p };
                (TEXT + i * 0xB0, end, unwind)
            })
            .collect();
        entries.push((end, end + 0x10, unwind));
        entries
    })
}

/// The residual shape the fold cannot remove: `chains` primaries in the last
/// 4 KiB of `.text`, outside the entry `O` before them, each with a fragment
/// nested in `O` running to near `O`'s end. Deduplicating those bytes would
/// narrow each primary's own extent, so they are decoded again with their
/// chains, and the budget is what holds them.
fn primaries_outside_with_nested_fragments(chains: u32) -> Vec<u8> {
    let outer_end = TEXT + 0x2F000;
    pdata_image(true, |pdata_rva, unwind| {
        let mut entries = vec![(TEXT, outer_end, unwind)];
        for j in 0..chains {
            let primary = 1 + chains + j;
            entries.push((
                TEXT + 0x10 + 0x10 * j,
                outer_end - 0x1000,
                (pdata_rva + 12 * primary) | 1,
            ));
        }
        for j in 0..chains {
            let begin = outer_end + 0x10 * j;
            entries.push((begin, begin + 0x10, unwind));
        }
        entries
    })
}

type DoorResult = Result<
    (
        Vec<rdex::pointer_tables::PtrTable>,
        rdex::diagnostics::Diagnostics,
    ),
    PointerTablesError,
>;

/// The four doors of R13's work test over `image`, each with its result
/// and how long it took.
fn four_doors(image: &PeImage) -> Vec<(&'static str, DoorResult, Duration)> {
    let pdata = rdex::read_pe_exception_directory(image).unwrap();
    let memory = image.as_memory();
    let timed = |call: &dyn Fn() -> DoorResult| {
        let started = Instant::now();
        let found = call();
        (found, started.elapsed())
    };
    let doors: [(&'static str, &dyn Fn() -> DoorResult); 4] = [
        ("pointer_tables_with_diagnostics (no functions)", &|| {
            pointer_tables::pointer_tables_with_diagnostics(image, None, &[])
        }),
        (
            "pointer_tables_with_diagnostics (the .pdata functions)",
            &|| pointer_tables::pointer_tables_with_diagnostics(image, None, &pdata),
        ),
        ("pointer_tables_from_parsed (the .pdata functions)", &|| {
            pointer_tables::pointer_tables_from_parsed(
                &rdex::parsed_image::ParsedImage::new(image),
                None,
                &pdata,
            )
        }),
        (
            "pointer_tables_from_memory_with_diagnostics (no functions)",
            &|| {
                pointer_tables::pointer_tables_from_memory_with_diagnostics(
                    &memory,
                    image.base(),
                    None,
                    &[],
                )
            },
        ),
    ];
    doors
        .into_iter()
        .map(|(door, call)| {
            let (found, elapsed) = timed(call);
            (door, found, elapsed)
        })
        .collect()
}

/// R13 fix round 1, I-1: nested entries with chains — each nested entry a
/// primary with a fragment (a), or a fragment of a nested primary (b) — are
/// decoded once too: a nested primary's chain is folded into the unit of
/// the entry that contains it. On every door `.text` is decoded at most once
/// and the budget is never reached. Before the fold (`6c6fe58`) each nested
/// entry was decoded again with its chain, up to the budget: 3.4 × the image.
/// Fix round 2 (I-2) adds (c), the outer entry a fragment of a nested one —
/// a cycle no nested entry's walk returned through — and (d), a chain of 70
/// "nested in, fragment of" links, longer than the round-1 step limit: on
/// `b3824fa` both fell back to decoding each nested entry whole, 784,352 and
/// 783,648–784,353 bytes with `PE0063`. Fix round 3 (I-3) adds (e) and
/// (f): every nested entry a fragment of one primary, the outer entry too (e)
/// or its own primary (f). That one unit held a thousand ranges nested in
/// each other, unmerged: on `c26de9c` 784,368 bytes with `PE0063`. Its ranges
/// are merged now, so (e) decodes `.text` once and (f) twice — once in the
/// outer function's unit, once in the primary's.
#[test]
fn nested_entries_with_chains_are_decoded_once_on_every_door() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const NESTED: u32 = 1_000;
    let text = 0x30000u64;
    let mut wrong: Vec<String> = Vec::new();
    for (shape, file, case, times) in [
        (
            "(a) nested entries with fragments",
            nested_with_fragments(NESTED),
            "with its chained fragments folded in",
            1,
        ),
        (
            "(b) nested entries that are fragments",
            nested_as_fragments(NESTED),
            "it is a fragment of folded in",
            1,
        ),
        (
            "(c) nested entries under a cycle",
            nested_under_a_cycle(NESTED),
            "are decoded once, in the unit of the function at RVA",
            1,
        ),
        (
            "(d) nested entries under a chain of 70 links",
            nested_under_a_long_chain(NESTED, 70),
            "are decoded once, in the unit of the function at RVA",
            1,
        ),
        (
            "(e) the outer entry and every nested entry fragments of one primary",
            nested_fragments_of_one_primary(NESTED, true),
            "are decoded once, in the unit of the function at RVA",
            1,
        ),
        (
            "(f) every nested entry a fragment of one primary, the outer its own",
            nested_fragments_of_one_primary(NESTED, false),
            "are decoded again, with that chain",
            2,
        ),
    ] {
        let image = PeImage::load(&file).unwrap();
        let size_of_image = image.size_of_image();
        for (door, found, elapsed) in four_doors(&image) {
            let (_, diagnostics) = found.unwrap();
            let decoded = decoded_bytes(&diagnostics);
            eprintln!(
                "{shape}, {door}: {decoded} bytes decoded of a {size_of_image}-byte image, {elapsed:?}"
            );
            let ceilings: Vec<&str> = diagnostics
                .by_code("PE0063")
                .iter()
                .map(|d| d.message.as_str())
                .collect();
            // Each nested entry says which case applies (fix round 1).
            let named = diagnostics
                .by_code("PE0068")
                .iter()
                .any(|d| d.message.contains(case));
            if decoded > times * text || !ceilings.is_empty() || !named {
                wrong.push(format!(
                    "{shape}, {door}: {decoded} bytes decoded, above {times} × a .text of {text} bytes ({size_of_image}-byte image), or PE0063: {ceilings:?}, or no PE0068 saying `{case}`: {named}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// R13 fix round 2, aimed at the fold's resolution: one cycle of "nested
/// in, fragment of" through every entry of the table ([`one_long_cycle`]).
/// Every member resolves to one unit, `.text` is decoded at most once and
/// never past the budget, and the resolution's work is linear in the
/// entries: eight times the pairs costs well under sixteen times the cycles
/// of this thread (task GATEFLAKE-A's clock), where a walk per entry around
/// the cycle would cost sixty-four.
#[test]
fn a_cycle_through_the_whole_table_resolves_in_linear_work() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut cycles = Vec::new();
    for pairs in [5_000u32, 40_000] {
        let image = PeImage::load(&one_long_cycle(pairs)).unwrap();
        let clock = thread_clock::Stopwatch::start();
        let (_, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(&image, None, &[]).unwrap();
        let (spent, cpu) = (clock.cycles(), clock.cpu());
        let decoded = decoded_bytes(&diagnostics);
        eprintln!(
            "one cycle of {} entries: {decoded} bytes decoded, {cpu:?} on this thread's CPU, {spent} cycles",
            2 * pairs
        );
        assert!(decoded <= 0x30000, "{pairs} pairs: {decoded} bytes decoded");
        assert!(
            diagnostics.by_code("PE0063").is_empty(),
            "{pairs} pairs:\n{diagnostics}"
        );
        assert!(
            diagnostics
                .by_code("PE0068")
                .iter()
                .filter(|d| !d.message.starts_with("…and"))
                .all(|d| d.message.contains("are decoded once")),
            "{pairs} pairs: every member is folded into the one unit:\n{diagnostics}"
        );
        cycles.push(spent);
    }
    assert!(
        cycles[1] < cycles[0].saturating_mul(16),
        "5,000 pairs {} cycles, 40,000 pairs {} cycles of this thread: the resolution grew faster than the table",
        cycles[0],
        cycles[1]
    );
}

/// R13 fix round 1, I-1's residual: a nested entry chained to a primary
/// **outside** the entry that contains it cannot be folded without moving
/// that primary's extent, so it is decoded again with its chain, and each
/// such entry says so (`PE0068`). 64 of them over one 192 KiB entry ask for
/// 12 MB of a 208,896-byte image: the image budget holds every door to
/// `MAX_DECODE_BYTES_PER_IMAGE_BYTE × SizeOfImage` and `PE0063` names it.
#[test]
fn nested_fragments_of_primaries_outside_are_held_by_the_budget_on_every_door() {
    use rdex::limits::MAX_DECODE_BYTES_PER_IMAGE_BYTE;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const CHAINS: u32 = 64;
    let image = PeImage::load(&primaries_outside_with_nested_fragments(CHAINS)).unwrap();
    let size_of_image = image.size_of_image();
    let budget = MAX_DECODE_BYTES_PER_IMAGE_BYTE * size_of_image;
    let multiple = format!(
        "(MAX_DECODE_BYTES_PER_IMAGE_BYTE ({MAX_DECODE_BYTES_PER_IMAGE_BYTE}) × SizeOfImage ({size_of_image})) was spent"
    );
    for (door, found, elapsed) in four_doors(&image) {
        let (_, diagnostics) = found.unwrap();
        let decoded = decoded_bytes(&diagnostics);
        eprintln!(
            "{door}: {CHAINS} nested fragments of primaries outside, {decoded} bytes decoded of a {budget}-byte budget, {elapsed:?}"
        );
        assert!(decoded <= budget, "{door}: {decoded} > {budget}");
        assert!(
            decoded > 0x30000,
            "{door}: the repeats are decoded until the budget, not folded away: {decoded}"
        );
        assert!(
            diagnostics
                .by_code("PE0063")
                .iter()
                .any(|d| d.message.contains(&multiple)),
            "{door}: the budget is named:\n{diagnostics}"
        );
        let again = diagnostics
            .by_code("PE0068")
            .iter()
            .filter(|d| {
                d.message
                    .contains("whose chain is decoded in the unit of the function at RVA")
                    && d.message.contains("are decoded again, with that chain")
            })
            .count();
        assert_eq!(again, CHAINS as usize, "{door}:\n{diagnostics}");
    }
}

/// The bytes the scan handed its decoder, from its summary (`PE0064`).
fn decoded_bytes(diagnostics: &rdex::diagnostics::Diagnostics) -> u64 {
    let summary = diagnostics.by_code("PE0064")[0].to_string();
    let (before, _) = summary
        .split_once(" byte(s) of code decoded for them")
        .unwrap_or_else(|| panic!("the summary states no bytes decoded: {summary}"));
    before
        .rsplit(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no count before the bytes decoded: {summary}"))
}

/// R13, the work: on the fuzz shape (every later entry nested in the first)
/// every door decodes each byte of `.text`
/// at most once — not each entry's whole range, 109 MB for a 221 KB image —
/// and names the overlaps, without the image budget's `PE0063`. Before the
/// fix (red first, on the tree with only the counter, `114d978`): 109,387,968
/// bytes (no functions) and 109,387,712 (the `.pdata` functions) decoded by
/// the four doors, 2.7–3.0 s each in release; after it 196,608 and 196,352
/// bytes, 7–11 ms.
#[test]
fn overlapping_pdata_entries_decode_each_byte_once_on_every_door() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const ENTRIES: u32 = 1_064;
    let file = overlapping_pdata(true, ENTRIES);
    let image = PeImage::load(&file).unwrap();
    let size_of_image = image.size_of_image();
    let text = 0x30000u64;
    let pdata = rdex::read_pe_exception_directory(&image).unwrap();
    assert_eq!(pdata.len(), ENTRIES as usize);
    let ranges: u64 = pdata.iter().map(|f| u64::from(f.end - f.begin)).sum();
    let memory = image.as_memory();
    type Door<'a> = (
        &'a str,
        Box<
            dyn Fn() -> Result<
                    (
                        Vec<rdex::pointer_tables::PtrTable>,
                        rdex::diagnostics::Diagnostics,
                    ),
                    rdex::pointer_tables::PointerTablesError,
                > + 'a,
        >,
    );
    let doors: Vec<Door<'_>> = vec![
        (
            "pointer_tables_with_diagnostics (no functions)",
            Box::new(|| pointer_tables::pointer_tables_with_diagnostics(&image, None, &[])),
        ),
        (
            "pointer_tables_with_diagnostics (the .pdata functions)",
            Box::new(|| pointer_tables::pointer_tables_with_diagnostics(&image, None, &pdata)),
        ),
        (
            "pointer_tables_from_parsed (the .pdata functions)",
            Box::new(|| {
                pointer_tables::pointer_tables_from_parsed(
                    &rdex::parsed_image::ParsedImage::new(&image),
                    None,
                    &pdata,
                )
            }),
        ),
        (
            "pointer_tables_from_memory_with_diagnostics (no functions)",
            Box::new(|| {
                pointer_tables::pointer_tables_from_memory_with_diagnostics(
                    &memory,
                    image.base(),
                    None,
                    &[],
                )
            }),
        ),
    ];
    // Every door is run and reported before any is judged, so a red names
    // them all.
    let mut wrong: Vec<String> = Vec::new();
    for (door, call) in &doors {
        let started = Instant::now();
        let (_, diagnostics) = call().unwrap();
        let elapsed = started.elapsed();
        let decoded = decoded_bytes(&diagnostics);
        eprintln!(
            "{door}: {ENTRIES} overlapping entries, {ranges} bytes of ranges over a {size_of_image}-byte image: {decoded} bytes decoded, {elapsed:?}"
        );
        if decoded > text {
            wrong.push(format!(
                "{door}: {decoded} bytes decoded for jump tables over a .text of {text} bytes ({size_of_image}-byte image, {ranges} bytes of .pdata ranges): an overlapping entry's bytes were decoded again"
            ));
        }
        if !diagnostics.by_code("PE0063").is_empty() {
            wrong.push(format!(
                "{door}: no ceiling is needed when each byte is decoded once:\n{diagnostics}"
            ));
        }
        // The first 64 overlaps are named one by one, and the rest counted
        // exactly (the sink's cap per code).
        let overlaps = diagnostics.by_code("PE0068");
        let counted = format!("(of {}) not listed", ENTRIES - 1);
        if overlaps.len() != 65 || !overlaps[64].message.contains(&counted) {
            wrong.push(format!(
                "{door}: {} PE0068 entries, not 64 overlaps named and one line counting all {}",
                overlaps.len(),
                ENTRIES - 1
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// R13, the names: every overlap is its own `PE0068`, in both shapes.
///
/// * **Nested** (the fuzz shape: every entry ends where the first does) —
///   each later entry is named as lying inside the first, whose function
///   decodes its bytes once.
/// * **Partial** (a staircase: each entry ends `0x50` bytes past the next
///   one's begin) — each earlier entry is named as clipped to the next one's
///   begin, with the bytes the two share.
///
/// Either way each byte is decoded once: `.text` whole on the empty door.
#[test]
fn every_overlapping_pdata_entry_is_named() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const ENTRIES: u32 = 8;
    let begin = |i: u32| TEXT + i * 0xB0;
    let common_end = TEXT + 0x30000 - 0x100;
    let nested = PeImage::load(&overlapping_pdata(true, ENTRIES)).unwrap();
    let staircase = PeImage::load(&overlapping_pdata_ending(true, ENTRIES, |i| {
        begin(i) + 0x100
    }))
    .unwrap();
    for (shape, image, named) in [
        (
            "nested",
            &nested,
            Box::new(|i: u32, d: &rdex::diagnostics::Refusal| {
                // Entry i + 1 inside entry 0.
                let inner = begin(i + 1);
                d.subject == format!("RUNTIME_FUNCTION at RVA {inner:#x}")
                    && d.message.contains(&format!(
                        "the entry RVA {inner:#x}..{common_end:#x} lies inside the entry RVA {:#x}..{common_end:#x}",
                        begin(0)
                    ))
                    && d.message
                        .contains(&format!("its {} byte(s) are decoded once", common_end - inner))
            }) as Box<dyn Fn(u32, &rdex::diagnostics::Refusal) -> bool>,
        ),
        (
            "partial",
            &staircase,
            Box::new(|i: u32, d: &rdex::diagnostics::Refusal| {
                // Entry i clipped at entry i + 1's begin.
                let (outer, next) = (begin(i), begin(i + 1));
                d.subject == format!("RUNTIME_FUNCTION at RVA {outer:#x}")
                    && d.message.contains(&format!(
                        "the entry RVA {outer:#x}..{:#x} runs past the entry RVA {next:#x}..{:#x}",
                        outer + 0x100,
                        next + 0x100
                    ))
                    && d.message
                        .contains(&format!("decoded as RVA {outer:#x}..{next:#x}"))
                    && d.message.contains("the 80 byte(s) the two share")
            }),
        ),
    ] {
        let (_, diagnostics) =
            pointer_tables::pointer_tables_with_diagnostics(image, None, &[]).unwrap();
        let overlaps = diagnostics.by_code("PE0068");
        assert_eq!(
            overlaps.len(),
            ENTRIES as usize - 1,
            "{shape}:\n{diagnostics}"
        );
        for i in 0..ENTRIES - 1 {
            assert!(
                overlaps.iter().any(|d| named(i, d)),
                "{shape}: overlap {i} not named:\n{diagnostics}"
            );
        }
        assert_eq!(
            decoded_bytes(&diagnostics),
            0x30000,
            "{shape}:\n{diagnostics}"
        );
    }
}

/// R13, the budget: the `.pdata` doors cannot decode more than the code
/// sections once overlaps are decoded once (save the repeats of
/// `nested_fragments_of_primaries_outside_are_held_by_the_budget_on_every_door`),
/// so the image whose decode is
/// legitimately larger than `MAX_DECODE_BYTES_PER_IMAGE_BYTE × SizeOfImage`
/// is one whose **caller** asks for more: an x86 image (no `.pdata`: the
/// caller's ranges are all its decoder has) and 64 overlapping ranges over
/// its `.text`, 12.5 MB asked of a 208 KB image. The ranges the budget pays
/// for are decoded, the rest are not, and `PE0063` names the multiple and
/// how many were left — never a silent truncation. The absolute ceiling's
/// test door is held to the multiple too: no door decodes past it.
#[test]
fn the_image_budget_is_proportional_to_size_of_image_and_named_when_spent() {
    use rdex::limits::MAX_DECODE_BYTES_PER_IMAGE_BYTE;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const RANGES: u32 = 64;
    let file = overlapping_pdata(false, 0);
    let image = PeImage::load(&file).unwrap();
    let size_of_image = image.size_of_image();
    let text_end = TEXT + 0x30000;
    let ranges: Vec<rdex::PeRuntimeFunction> = (0..RANGES)
        .map(|i| rdex::PeRuntimeFunction {
            begin: TEXT + i * 16,
            end: text_end,
            unwind_info: 0,
        })
        .collect();
    let budget = MAX_DECODE_BYTES_PER_IMAGE_BYTE * size_of_image;
    let mut paid = 0u64;
    let mut decoded_ranges = 0usize;
    for range in &ranges {
        let len = u64::from(range.end - range.begin);
        if paid + len > budget {
            break;
        }
        paid += len;
        decoded_ranges += 1;
    }
    let asked: u64 = ranges.iter().map(|r| u64::from(r.end - r.begin)).sum();
    assert!(
        asked > budget,
        "{asked} bytes asked of a {budget}-byte budget"
    );
    let unread = RANGES as usize - decoded_ranges;
    let named = format!(
        "the image decode budget of {budget} bytes (MAX_DECODE_BYTES_PER_IMAGE_BYTE ({MAX_DECODE_BYTES_PER_IMAGE_BYTE}) × SizeOfImage ({size_of_image})) was spent: {unread} function range(s) after it were not decoded"
    );
    for (door, found) in [
        (
            "pointer_tables_with_diagnostics",
            pointer_tables::pointer_tables_with_diagnostics(&image, None, &ranges),
        ),
        (
            "pointer_tables_with_budgets (no absolute ceiling)",
            pointer_tables::pointer_tables_with_budgets(&image, &ranges, u64::MAX, usize::MAX),
        ),
    ] {
        let (_, diagnostics) = found.unwrap();
        let decoded = decoded_bytes(&diagnostics);
        eprintln!(
            "{door}: {RANGES} caller ranges, {asked} bytes asked of a {size_of_image}-byte image: {decoded} decoded"
        );
        assert_eq!(decoded, paid, "{door}:\n{diagnostics}");
        assert!(
            diagnostics
                .by_code("PE0063")
                .iter()
                .any(|d| d.message.contains(&named)),
            "{door}: the budget is named, with the {unread} ranges it stopped:\n{diagnostics}"
        );
    }
}
