//! X86-RECALL S3-L fixtures for the S3 copy of the laboratory. Synthetic
//! PE32 images only: no byte, seed or address comes from a development or
//! held-out image. The frozen fixtures (`x86_recall_tests.rs`) also run
//! against this copy, each run checked against the frozen file.
use super::*;

fn variant(name: &str) -> Variant {
    variants().into_iter().find(|v| v.name == name).unwrap()
}

const S3: [&str; 3] = ["S3-fp", "S3-pre", "S3-df"];

// The frozen fixture builder, repeated here because the frozen test module
// keeps it private: same layout, same sections, same relocation encoding.
struct Fixture {
    code: Vec<u8>,
    data: Vec<u8>,
    reloc: BTreeSet<u32>,
}
impl Fixture {
    fn new() -> Self {
        let mut s = Self {
            code: vec![0xcc; 0x1000],
            data: vec![0; 0x1000],
            reloc: BTreeSet::new(),
        };
        s.ptr(0x3ff0, 0);
        s
    }
    fn put(&mut self, at: u32, bytes: &[u8]) {
        let n = (at - 0x1000) as usize;
        self.code[n..n + bytes.len()].copy_from_slice(bytes);
    }
    fn word(&mut self, at: u32, value: u32) {
        let n = (at - 0x3000) as usize;
        self.data[n..n + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn branch(&mut self, at: u32, opcode: u8, target: u32) {
        self.put(at, &[opcode]);
        self.put(at + 1, &(target.wrapping_sub(at + 5) as i32).to_le_bytes());
    }
    fn ptr(&mut self, site: u32, target: u32) {
        let bytes = (0x1000_0000u32 + target).to_le_bytes();
        if site < 0x2000 {
            self.put(site, &bytes);
        } else {
            let at = (site - 0x3000) as usize;
            self.data[at..at + 4].copy_from_slice(&bytes);
        }
        self.reloc.insert(site);
    }
    fn immediate(&mut self, at: u32, target: u32) {
        self.put(at, &[0x68]);
        self.ptr(at + 1, target);
    }
    /// `jmp [eax*4 + table]` at `at`, its table relocated.
    fn switch(&mut self, at: u32, table: u32, labels: &[u32]) {
        self.put(at, &[0xff, 0x24, 0x85]);
        self.ptr(at + 3, table);
        for (n, &label) in labels.iter().enumerate() {
            self.ptr(table + 4 * n as u32, label);
        }
    }
    /// A C++ registration at `at`: `push thunk`, then FS:[0], then `next`.
    fn registration(&mut self, at: u32, thunk: u32) {
        self.immediate(at, thunk);
        self.put(at + 5, &[0x64, 0xa1, 0, 0, 0, 0]);
    }
    /// An EH thunk `mov eax, table; jmp 0x1800` at `at`.
    fn thunk(&mut self, at: u32, table: u32, relocated: bool) {
        self.put(at, &[0xb8]);
        self.ptr(at + 1, table);
        if !relocated {
            self.reloc.remove(&(at + 1));
        }
        self.branch(at + 5, 0xe9, 0x1800);
        self.put(0x1800, &[0xc3]);
    }
    /// A valid 0x19930522 FuncInfo at `base`: two states, the first with an
    /// unwind action at `action`, and one try block with one handler.
    fn funcinfo(&mut self, base: u32, action: u32, handler: u32) {
        for (at, value) in [
            (0, 0x1993_0522),
            (4, 2),
            (0xc, 1),
            (0x20, 1),
            (0x30, u32::MAX),
            (0x48, 1),
            (0x4c, 1),
        ] {
            self.word(base + at, value);
        }
        self.ptr(base + 8, base + 0x30);
        self.ptr(base + 0x10, base + 0x40);
        self.ptr(base + 0x34, action);
        self.ptr(base + 0x50, base + 0x60);
        self.ptr(base + 0x6c, handler);
    }
    fn image(&self) -> PeImage {
        let mut rel = Vec::new();
        let mut pages: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
        for &site in &self.reloc {
            pages
                .entry(site & !0xfff)
                .or_default()
                .push(0x3000 | (site & 0xfff) as u16);
        }
        for (page, mut entries) in pages {
            if entries.len() % 2 != 0 {
                entries.push(0);
            }
            rel.extend(page.to_le_bytes());
            rel.extend((8 + entries.len() as u32 * 2).to_le_bytes());
            for entry in entries {
                rel.extend(entry.to_le_bytes());
            }
        }
        let mut file = vec![0u8; 0x400];
        file[..2].copy_from_slice(b"MZ");
        file[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        file[0x40..0x44].copy_from_slice(b"PE\0\0");
        file[0x44..0x46].copy_from_slice(&0x14cu16.to_le_bytes());
        file[0x46..0x48].copy_from_slice(&3u16.to_le_bytes());
        file[0x54..0x56].copy_from_slice(&0xe0u16.to_le_bytes());
        file[0x56..0x58].copy_from_slice(&0x22u16.to_le_bytes());
        let o = 0x58;
        file[o..o + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        for (offset, value) in [
            (16, 0x1000u32),
            (28, 0x1000_0000),
            (32, 0x1000),
            (36, 0x200),
            (56, 0x5000),
            (60, 0x400),
            (92, 16),
        ] {
            file[o + offset..o + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let d = o + 96 + 5 * 8;
        file[d..d + 4].copy_from_slice(&0x4000u32.to_le_bytes());
        file[d + 4..d + 8].copy_from_slice(&(rel.len() as u32).to_le_bytes());
        for (n, (name, rva, flags, data)) in [
            (".text", 0x1000u32, 0x6000_0020u32, self.code.clone()),
            (".rdata", 0x3000, 0x4000_0040, self.data.clone()),
            (".reloc", 0x4000, 0x4000_0040, rel),
        ]
        .into_iter()
        .enumerate()
        {
            let h = o + 0xe0 + n * 40;
            let raw = file.len();
            let size = data.len().max(1).div_ceil(0x200) * 0x200;
            file[h..h + name.len()].copy_from_slice(name.as_bytes());
            for (offset, value) in [
                (8, data.len().max(1) as u32),
                (12, rva),
                (16, size as u32),
                (20, raw as u32),
                (36, flags),
            ] {
                file[h + offset..h + offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            file.resize(raw + size, 0);
            file[raw..raw + data.len()].copy_from_slice(&data);
        }
        PeImage::load(&file).unwrap()
    }
    fn run(&self, roots: &[u32], v: Variant) -> ResultSet {
        let image = self.image();
        let map = FunctionMap::of(&image, None);
        run_seeded(
            &image,
            &map,
            v,
            &mut || false,
            Some(&roots.iter().copied().collect()),
        )
        .unwrap()
    }
}

/// The frozen `anchored_only_cxx_fixture`: FuncInfo 0x3000 (action 0x1400,
/// handler 0x1500), registered at 0x1100 through the EH thunk 0x1700.
fn anchored_only() -> Fixture {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    f.funcinfo(0x3000, 0x1400, 0x1500);
    f.ptr(0x3080, 0x3000); // a data reference alone is not a code anchor
    f.registration(0x1100, 0x1700);
    f.put(0x110b, &[0xc3]);
    f.thunk(0x1700, 0x3000, true);
    f
}

/// Decisions: start and sources, refusal and reason, rule.
type Decisions = (
    BTreeMap<u32, BTreeSet<Source>>,
    BTreeMap<u32, Reason>,
    BTreeMap<u32, &'static str>,
);
fn decisions(r: &ResultSet) -> Decisions {
    (r.accepted.clone(), r.refused.clone(), r.rule.clone())
}

/// Every (delayed, reverse) case of a fixture, by the scan route and by the
/// anchored route alone (the scan seam suppresses table 0x3000): the cases
/// whose decisions differ between the two routes.
fn route_differences(
    build: impl Fn(bool) -> Fixture,
    v: Variant,
) -> Vec<(bool, bool, Decisions, Decisions)> {
    let mut out = Vec::new();
    for delayed in [false, true] {
        for reverse in [false, true] {
            let f = build(delayed);
            let roots: &[u32] = if delayed {
                &[0x1000]
            } else {
                &[0x1000, 0x1100]
            };
            let v = Variant { reverse, ..v };
            let scan = decisions(&f.run(roots, v));
            let anchor = decisions(&f.run(
                roots,
                Variant {
                    cxx_scan_skip: Some(0x3000),
                    ..v
                },
            ));
            if scan != anchor {
                out.push((delayed, reverse, scan, anchor));
            }
        }
    }
    out
}

/// With `delayed`, 0x1100 is reached only by a call from 0x1000, so the
/// anchored route finds the slot one round after the forward was walked.
fn delay(f: &mut Fixture, delayed: bool) {
    if delayed {
        f.branch(0x1000, 0xe8, 0x1100);
        f.put(0x1005, &[0xc3]);
    }
}

/// decisions:160, the required fixture: the slot 0x3034's thunk 0x1400
/// forwards to F = 0x1600, which holds a switch whose relocated table lists
/// two labels inside F. The required hypothesis is that the early slot
/// prevents consumption of F's table. Observed instead: the registration's
/// owned funclet walk reaches F on both routes and consumes both slots.
/// Keep the required RED prerequisite active; equality triggers the stop.
fn switch_inside_f(delayed: bool) -> Fixture {
    let mut f = anchored_only();
    f.branch(0x1400, 0xe9, 0x1600);
    f.switch(0x1600, 0x3400, &[0x1650, 0x1660]);
    f.put(0x1650, &[0xc3]);
    f.put(0x1660, &[0xc3]);
    f.ptr(0x3300, 0x1c00);
    f.put(0x1c00, &[0xc3]);
    delay(&mut f, delayed);
    f
}

#[test]
fn s3_switch_inside_f_is_red_on_ehu() {
    let red = route_differences(switch_inside_f, variant("R-inh-sb-ehu"));
    assert!(
        red.iter().any(|(delayed, _, _, _)| *delayed),
        "the late-slot defect must be reproduced"
    );
    for (delayed, reverse, scan, anchor) in &red {
        assert!(*delayed, "only the late slot differs (reverse={reverse})");
        for label in [0x1650, 0x1660] {
            assert!(scan.0.contains_key(&label), "{label:#x}: {scan:?}");
            assert_eq!(anchor.1.get(&label), Some(&Reason::Data), "{label:#x}");
        }
    }
    // S3-off is the same file's ehu: the same defect.
    assert_eq!(
        route_differences(switch_inside_f, variant("S3-off")).len(),
        red.len()
    );
}

/// Optional raw evidence for the specified stop condition. The required RED
/// assertions above remain active: this records observations, not acceptance.
#[cfg(feature = "serde")]
#[test]
fn s3_late_slot_stop_evidence() {
    use std::io::Write;
    let Some(path) = std::env::var_os("X86_S3_FIXTURE_JSONL") else {
        return;
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    let mut cases = Vec::new();
    for (name, build) in [
        ("switch", switch_inside_f as fn(bool) -> Fixture),
        ("thunk-chain", thunk_chain),
    ] {
        for delayed in [false, true] {
            for reverse in [false, true] {
                cases.push((name, build(delayed), delayed, reverse, 0));
            }
        }
    }
    for k in [1, 3] {
        cases.push(("late-chain", late_chain(k), true, false, k));
    }
    for (fixture, f, delayed, reverse, k) in cases {
        let roots: &[u32] = if delayed {
            &[0x1000]
        } else {
            &[0x1000, 0x1100]
        };
        for name in ["R-inh-sb-ehu", "S3-off", "S3-fp", "S3-pre", "S3-df"] {
            for anchor_only in [false, true] {
                let r = f.run(
                    roots,
                    Variant {
                        reverse,
                        cxx_scan_skip: (anchor_only && k <= 1).then_some(0x3000),
                        s3_scan_skip_all: anchor_only && k > 1,
                        ..variant(name)
                    },
                );
                let row = serde_json::json!({
                    "fixture":fixture,"delayed":delayed,"reverse":reverse,"k":k,
                    "variant":name,"anchor_only":anchor_only,
                    "accepted":r.accepted.iter().map(|(&at, sources)| (at, format!("{sources:?}"))).collect::<BTreeMap<_, _>>(),
                    "refused":r.refused.iter().map(|(&at, why)| (at, format!("{why:?}"))).collect::<BTreeMap<_, _>>(),
                    "rule":r.rule,"walked":r.walked,"jump_tables":r.jump_tables,
                    "round_state":r.round_state,"rounds":r.rounds,"restarts":r.restarts,
                    "decoded":r.decoded,"budget":r.budget,"unique_bytes":r.unique_bytes,
                    "round_bytes":r.round_bytes,"scopes_read":r.scope_records_read,
                    "capped":r.capped,"cancelled":r.cancelled,"ceilings":r.ceilings,
                    "slots":r.cxx_slot_refusals,"forwarded_refusals":r.cxx_forwarded_refusals,
                    "seeded_tables":r.s3_tables_seeded,"route_status":format!("{:?}",r.cxx_route_status)
                });
                writeln!(file, "{row}").unwrap();
            }
        }
    }
}

#[cfg(feature = "serde")]
#[test]
fn s3_off_replays_cancellation_after_a_successful_poll() {
    let mut f = Fixture::new();
    f.code.fill(0x90);
    let image = f.image();
    let map = FunctionMap::of(&image, None);
    let mut asks = 0;
    let r = run(&image, &map, variant("S3-off"), &mut || {
        asks += 1;
        asks >= 2
    })
    .unwrap();
    assert!(r.cancelled);
    assert_eq!(asks, 2);
    assert_eq!(r.asks, 2);
}

#[test]
fn s3_switch_inside_f_both_routes_on_each_s3_variant() {
    for name in S3 {
        let diff = route_differences(switch_inside_f, variant(name));
        assert!(diff.is_empty(), "{name}: {diff:?}");
    }
}

/// L-d: the slot's thunk 0x1400 forwards through a second thunk 0x1420 to
/// F = 0x1600, which holds the switch.
fn thunk_chain(delayed: bool) -> Fixture {
    let mut f = switch_inside_f(delayed);
    f.branch(0x1400, 0xe9, 0x1420);
    f.branch(0x1420, 0xe9, 0x1600);
    f
}

#[test]
fn s3_thunk_chain_routes() {
    let ehu = route_differences(thunk_chain, variant("R-inh-sb-ehu"));
    assert!(
        !ehu.is_empty(),
        "the chain carries the same late-slot defect"
    );
    for name in S3 {
        let diff = route_differences(thunk_chain, variant(name));
        assert!(diff.is_empty(), "{name}: {diff:?}");
    }
    for name in ["R-inh-sb-ehu", "S3-fp"] {
        let r = thunk_chain(true).run(&[0x1000], variant(name));
        assert_eq!(
            r.refused.get(&0x1600),
            Some(&Reason::ProposerDemoted(0x1400)),
            "{name}: the chain's end keeps the slot's origin"
        );
    }
}

/// L-d: a dual-use slot. The FuncInfo slot 0x3034 is also the first entry
/// of a switch table read by 0x1300, a function reached by a call.
fn dual_use(delayed: bool) -> Fixture {
    let mut f = switch_inside_f(delayed);
    let at = if delayed { 0x1005 } else { 0x1000 };
    f.branch(at, 0xe8, 0x1300);
    f.put(at + 5, &[0xc3]);
    f.switch(0x1300, 0x3034, &[0x1400]);
    f
}

#[test]
fn s3_dual_use_slot_routes() {
    for name in S3 {
        let diff = route_differences(dual_use, variant(name));
        assert!(diff.is_empty(), "{name}: {diff:?}");
    }
    let r = dual_use(true).run(&[0x1000], variant("S3-fp"));
    assert_eq!(
        r.refused.get(&0x1400),
        Some(&Reason::ScopeFunclet(0x3000)),
        "the slot refusal is named before the consumed data"
    );
}

/// L-b: one FuncInfo through two thunks, one with a relocated `mov` (an
/// accepted record) and one without (an unrelocated route row). Whichever
/// walk comes last writes the anchored route row; decisions must not depend
/// on that order or on the route.
fn route_row(delayed: bool) -> Fixture {
    let mut f = switch_inside_f(delayed);
    f.registration(0x1200, 0x1720);
    f.put(0x120b, &[0xc3]);
    f.thunk(0x1720, 0x3000, false);
    let at = if delayed { 0x1005 } else { 0x1000 };
    f.branch(at, 0xe8, 0x1200);
    f.put(at + 5, &[0xc3]);
    f
}

#[test]
fn s3_route_row_overwrite_keeps_decisions() {
    for name in S3 {
        let diff = route_differences(route_row, variant(name));
        assert!(diff.is_empty(), "{name}: {diff:?}");
    }
    // The row itself is diagnostic: record what each walk order leaves.
    let mut rows = BTreeSet::new();
    for reverse in [false, true] {
        let r = route_row(false).run(
            &[0x1000, 0x1100],
            Variant {
                reverse,
                ..variant("R-inh-sb-ehu")
            },
        );
        assert!(r.cxx_slot_refusals.contains(&(0x3000, 0x3034, 0x1400)));
        rows.insert(r.cxx_route_status[&("anchored", 0x3000)]);
    }
    assert!(
        rows.contains("unrelocated"),
        "L-b reproduced: an unrelocated thunk overwrites an accepted row: {rows:?}"
    );
}

/// A chain of `k` late slots: G1..Gk each register their own FuncInfo
/// (anchored route only, by the scan seam), and each is reached by a call
/// from the one before, so the slots arrive in rounds 2..k+1. Each FuncInfo's
/// unwind action is a thunk forwarding to a function holding a switch.
fn late_chain(k: u32) -> Fixture {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    for j in 0..k {
        let g = 0x1100 + 0x40 * j;
        let thunk = 0x1700 + 0x10 * j;
        let table = 0x3000 + 0x100 * j;
        let action = 0x1400 + 0x10 * j;
        let body = 0x1a00 + 0x40 * j;
        f.registration(g, thunk);
        if j + 1 < k {
            f.branch(g + 11, 0xe8, g + 0x40);
            f.put(g + 16, &[0xc3]);
        } else {
            f.put(g + 11, &[0xc3]);
        }
        f.thunk(thunk, table, true);
        f.funcinfo(table, action, 0x1500);
        f.branch(action, 0xe9, body);
        f.switch(body, 0x3800 + 0x10 * j, &[body + 0x10, body + 0x20]);
        f.put(body + 0x10, &[0xc3]);
        f.put(body + 0x20, &[0xc3]);
    }
    f.put(0x1500, &[0xc3]);
    f
}

#[test]
fn s3_restarts_are_bounded_and_charged_to_one_budget() {
    let k = 3;
    let f = late_chain(k);
    let skip = |name| Variant {
        s3_scan_skip_all: true,
        ..variant(name)
    };
    let ehu = f.run(&[0x1000], skip("R-inh-sb-ehu"));
    let fp = f.run(&[0x1000], skip("S3-fp"));
    let scan = f.run(&[0x1000], variant("S3-fp"));
    assert!(
        fp.restarts >= 1 && fp.restarts <= k as usize,
        "{}",
        fp.restarts
    );
    assert_eq!(scan.restarts, 0, "every slot known before round 1");
    assert_eq!(
        decisions(&fp),
        decisions(&scan),
        "the fixed point is the scan's"
    );
    assert_ne!(
        decisions(&ehu),
        decisions(&scan),
        "late facts must change ehu decisions for the proposed defect"
    );
    // G7: one budget, every iteration's decode and rounds counted.
    let round_bytes: u64 = fp.round_bytes.iter().flat_map(|r| r.values()).sum();
    assert_eq!(round_bytes, fp.decoded);
    assert_eq!(fp.round_state.len(), fp.rounds);
    assert!(fp.unique_bytes <= fp.decoded && fp.decoded <= fp.budget);
    assert!(fp.decoded > ehu.decoded, "the restart is charged");
    assert_eq!(fp.convergence, Some(fp.rounds));
    // A budget that ends during the restart publishes the last completed
    // iteration, with the named cut.
    let cut = f.run(
        &[0x1000],
        Variant {
            bytes: Some(ehu.decoded + 20),
            ..skip("S3-fp")
        },
    );
    assert_eq!(cut.restarts, 1);
    assert_eq!(decisions(&cut), decisions(&ehu));
    assert!(cut.capped && cut.convergence.is_none());
    assert!(
        cut.ceilings
            .iter()
            .any(|c| c.starts_with("S3 restart cut (PE0370)")),
        "{:?}",
        cut.ceilings
    );
    let round_bytes: u64 = cut.round_bytes.iter().flat_map(|r| r.values()).sum();
    assert_eq!(round_bytes, cut.decoded);
    assert!(cut.decoded <= cut.budget);
    assert_eq!(cut.round_state.len(), cut.rounds);
}

/// F5 (spec §5): an EH3 scope table has no 16-byte header and nothing reads
/// it, so its `__except` filter and handler, HIGHLOW pointers in `.rdata`,
/// become RelocatedPointer starts. Expected: false starts. Recorded only.
#[test]
fn s3_eh3_scope_handlers_become_pointer_starts_recorded() {
    let mut f = Fixture::new();
    // push ebp; mov ebp, esp; push -1; push scopetable; push handler3;
    // mov eax, fs:[0]; ret
    f.put(0x1000, &[0x55, 0x8b, 0xec, 0x6a, 0xff]);
    f.immediate(0x1005, 0x3200);
    f.immediate(0x100a, 0x1800);
    f.put(0x100f, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.put(0x1800, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.word(0x3200, u32::MAX);
    f.ptr(0x3204, 0x1500);
    f.ptr(0x3208, 0x1520);
    f.put(0x1500, &[0xb8, 1, 0, 0, 0, 0xc3]);
    f.put(0x1520, &[0xc3]);
    for name in ["R-inh-sb-ehu", "S3-fp", "S3-pre", "S3-df"] {
        let r = f.run(&[0x1000], variant(name));
        for block in [0x1500, 0x1520] {
            assert_eq!(
                r.accepted
                    .get(&block)
                    .map(|s| s.iter().copied().collect::<Vec<_>>()),
                Some(vec![Source::RelocatedPointer]),
                "{name} {block:#x}: F5 as recorded: {:?}",
                r.refused.get(&block)
            );
        }
    }
}

/// Every copy run with the S3 switches off is checked against the frozen
/// file (in `run_seeded`); the check must not vanish silently.
#[cfg(feature = "serde")]
#[test]
fn s3_a_copy_run_is_checked_against_the_frozen_file() {
    let before = crate::lab_s3::cross_checks();
    let f = switch_inside_f(true);
    for name in ["R-inh-sb-ehu", "S3-off", "S2-eh", "R"] {
        f.run(&[0x1000], variant(name));
    }
    assert_eq!(crate::lab_s3::cross_checks(), before + 4);
}

#[test]
fn s3_variants_are_ehu_plus_one_flag() {
    let ehu = format!(
        "{:?}",
        Variant {
            name: "",
            ..variant("R-inh-sb-ehu")
        }
    );
    for (name, flag) in [("S3-off", 0), ("S3-fp", 1), ("S3-pre", 2), ("S3-df", 3)] {
        let v = variant(name);
        assert_eq!(
            [v.s3_fp, v.s3_pre, v.s3_df],
            [flag == 1, flag == 2, flag == 3],
            "{name}"
        );
        let plain = Variant {
            name: "",
            s3_fp: false,
            s3_pre: false,
            s3_df: false,
            ..v
        };
        assert_eq!(format!("{plain:?}"), ehu, "{name}");
    }
}
