//! Synthetic counterparts of the named frozen laboratory fixtures. No corpus
//! bytes or ground-truth decisions enter these tests.
use super::*;
use crate::function_map::{FunctionMap, test_image};

#[path = "s3p2.rs"]
mod s3p2;

struct Fixture {
    code: Vec<u8>,
    data: Vec<u8>,
    reloc: BTreeSet<u32>,
    /// A writable `.data` section at `WDATA`, present only when non-empty.
    wdata: Vec<u8>,
}
/// Where [`Fixture::wdata`] is mapped when it is used.
const WDATA: u32 = 0x5000;
impl Fixture {
    fn new() -> Self {
        let mut f = Self {
            code: vec![0xcc; 0x1000],
            data: vec![0; 0x1000],
            reloc: BTreeSet::new(),
            wdata: Vec::new(),
        };
        f.ptr(0x3ff0, 0x3ff4); // Usable directory, with no code proposal.
        f
    }
    fn put(&mut self, at: u32, bytes: &[u8]) {
        self.code[(at - 0x1000) as usize..(at - 0x1000) as usize + bytes.len()]
            .copy_from_slice(bytes);
    }
    fn word(&mut self, at: u32, value: u32) {
        if at >= WDATA && at >= 0x3000 + self.data.len() as u32 {
            let at = (at - WDATA) as usize;
            if self.wdata.len() < at + 4 {
                self.wdata.resize(0x1000, 0);
            }
            self.wdata[at..at + 4].copy_from_slice(&value.to_le_bytes());
            return;
        }
        self.data[(at - 0x3000) as usize..(at - 0x3000) as usize + 4]
            .copy_from_slice(&value.to_le_bytes());
    }
    fn branch(&mut self, at: u32, opcode: u8, target: u32) {
        self.put(at, &[opcode]);
        self.put(at + 1, &target.wrapping_sub(at + 5).to_le_bytes());
    }
    fn ptr(&mut self, at: u32, target: u32) {
        let raw = 0x1000_0000 + target;
        if at < 0x2000 {
            self.put(at, &raw.to_le_bytes());
        } else {
            self.word(at, raw);
        }
        self.reloc.insert(at);
    }
    fn push(&mut self, at: u32, target: u32) {
        self.put(at, &[0x68]);
        self.ptr(at + 1, target);
    }
    fn image(&self, relocations: bool) -> PeImage {
        PeImage::load(&self.file(relocations)).expect("synthetic PE loads")
    }
    fn file(&self, relocations: bool) -> Vec<u8> {
        self.file_with(relocations, test_image::RDATA)
    }
    /// The image with `.rdata` given `characteristics`.
    fn file_with(&self, relocations: bool, characteristics: u32) -> Vec<u8> {
        let mut rel = Vec::new();
        if relocations {
            let mut pages: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
            for &at in &self.reloc {
                pages
                    .entry(at & !0xfff)
                    .or_default()
                    .push(0x3000 | (at & 0xfff) as u16);
            }
            for (page, mut slots) in pages {
                if slots.len() % 2 != 0 {
                    slots.push(0);
                }
                rel.extend(page.to_le_bytes());
                rel.extend((8 + slots.len() as u32 * 2).to_le_bytes());
                for slot in slots {
                    rel.extend(slot.to_le_bytes());
                }
            }
        }
        let reloc_rva = 0x3000 + (self.data.len() as u32).div_ceil(0x1000) * 0x1000;
        let mut directories = if relocations {
            vec![(5, reloc_rva, rel.len() as u32)]
        } else {
            Vec::new()
        };
        if self.data[0xd00..0xd04] != [0; 4] {
            directories.extend([(1, 0x3d00, 40), (12, 0x3da0, 8)]);
        }
        let mut sections = vec![
            (".text", 0x1000, test_image::CODE, self.code.clone()),
            (".rdata", 0x3000, characteristics, self.data.clone()),
            (".reloc", reloc_rva, test_image::RDATA, rel.clone()),
        ];
        if !self.wdata.is_empty() {
            assert!(reloc_rva + (rel.len() as u32).max(1) <= WDATA);
            // IMAGE_SCN_CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE.
            sections.push((".data", WDATA, 0xc000_0040, self.wdata.clone()));
        }
        test_image::build_file(false, &sections, &directories, 0x1000)
    }
    fn run(&self, roots: &[u32]) -> Output {
        let image = self.image(true);
        let mut work = Work::for_image(&image, Budget::for_image(&image).byte_limit);
        work.s3_shadow = true;
        discover_with_work(
            &image,
            &roots.iter().copied().collect(),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            Rc::new(work),
            0,
        )
    }
    fn run_s2(&self, roots: &[u32]) -> Output {
        let image = self.image(true);
        discover_s2(
            &image,
            &roots.iter().copied().collect(),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
        )
    }
    /// The frozen oracle refuses a malformed loader directory before discovery.
    /// The library's explicit source-refusal contract is asserted by its fixture.
    fn run_source_refused(&self, roots: &[u32]) -> Output {
        let image = self.image(true);
        discover(
            &image,
            &roots.iter().copied().collect(),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
        )
    }
    fn cxx() -> Self {
        let mut f = Self::new();
        f.put(0x1000, &[0xc3]);
        f.push(0x1100, 0x1700);
        f.put(0x1105, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
        f.put(0x1700, &[0xb8]);
        f.ptr(0x1701, 0x3000);
        f.branch(0x1705, 0xe9, 0x1800);
        f.put(0x1800, &[0xc3]);
        for (at, value) in [
            (0x3000, 0x1993_0522),
            (0x3004, 2),
            (0x300c, 1),
            (0x3020, 1),
            (0x3030, u32::MAX),
            (0x3048, 1),
            (0x304c, 1),
        ] {
            f.word(at, value);
        }
        f.ptr(0x3008, 0x3030);
        f.ptr(0x3010, 0x3040);
        f.ptr(0x3034, 0x1400);
        f.ptr(0x3050, 0x3060);
        f.ptr(0x306c, 0x1500);
        f.put(0x1400, &[0xc3]);
        f.put(0x1500, &[0xc3]);
        f
    }
}

/// `discover` with the fixed constants as its work limits. A test-sized
/// decode budget (far below the 1 MiB floor of any image's own) measures the
/// shared budget's cut, which the image-relative work bound of production
/// (`Work::for_budget`) would otherwise reach first.
fn discover_fixed(image: &PeImage, roots: &BTreeSet<u32>, budget: &mut Budget) -> Output {
    discover_with_work(
        image,
        roots,
        budget,
        &Checkpoint::never(),
        false,
        Rc::new(Work::new()),
        0,
    )
}

fn accepted(out: &Output) -> BTreeSet<u32> {
    out.accepted.iter().map(|p| p.0).collect()
}

/// Historical S2 source/accounting fixtures keep their frozen input domain;
/// S3 fixtures and production always use the ordinary discovery entry point.
fn discover_s2(
    image: &PeImage,
    roots: &BTreeSet<u32>,
    budget: &mut Budget,
    checkpoint: &Checkpoint<'_>,
) -> Output {
    let work = Work {
        s2_sources: true,
        ..Work::for_image(image, budget.byte_limit)
    };
    discover_with_work(image, roots, budget, checkpoint, false, Rc::new(work), 0)
}
fn reason(out: &Output, at: u32) -> Option<Reason> {
    out.candidates
        .iter()
        .find(|c| c.start == at)
        .map(|c| c.reason)
}

/// Lab: taken_arm_call_and_m1.
#[test]
fn taken_arm_call() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 14, 0xc3]);
    f.branch(0x1010, 0xe8, 0x1200);
    f.put(0x1015, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    assert_eq!(accepted(&f.run(&[0x1000])), BTreeSet::from([0x1200]));
}

/// S3's data pointer is an independent root, even without a calling owner.
#[test]
fn s3_library_accepts_a_relocated_pointer_root() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    assert!(accepted(&f.run(&[0x1000])).contains(&0x1200));
}

#[test]
fn s3_relocated_pointer_selection_filters_sites_and_targets() {
    let mut f = Fixture::new();
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    f.ptr(0x3110, 0x3000);
    f.ptr(0x3120, 0x1000);
    f.word(0x3124, 0x1000_2000);
    f.ptr(0x3130, 0x1000); // A lone pointer to the section start remains eligible.
    f.ptr(0x3140, 0x1200);
    f.reloc.remove(&0x3140); // Pointer-shaped bytes alone are not evidence.
    f.ptr(0x1001, 0x1200);
    let image = f.image(true);
    let checkpoint = Checkpoint::never();
    let mut sites = Sites::over(&image, &checkpoint);
    sites.fill(
        relocation_blocks(&image).unwrap().0,
        &mut checkpoint.stride(cancel::PER_ITEM),
    );
    let collect = |loader: &[(u32, u32)], data: &[(u32, u32)]| {
        sources::RelocatedPointers::new(&image, &sites, loader, data, &checkpoint)
            .collect::<Vec<_>>()
    };
    assert_eq!(collect(&[], &[]), vec![(0x3100, 0x1200), (0x3130, 0x1000)]);
    assert_eq!(collect(&[(0x3100, 0x3104)], &[]), vec![(0x3130, 0x1000)]);
    assert_eq!(collect(&[], &[(0x1200, 0x1201)]), vec![(0x3130, 0x1000)]);
    let writable = PeImage::load(&f.file_with(true, test_image::RDATA | 0x8000_0000)).unwrap();
    assert!(
        sources::RelocatedPointers::new(&writable, &sites, &[], &[], &checkpoint)
            .next()
            .is_none()
    );
    let cancelled: crate::cancel::CancelProbe = std::sync::Arc::new(|| true);
    let stopped = Checkpoint::new(Some(&cancelled));
    let mut iter = sources::RelocatedPointers::new(&image, &sites, &[], &[], &stopped);
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
}

/// S3's data pointer is an independent root, even without a calling owner.
#[test]
fn s3_oracle_accepts_a_relocated_pointer_root() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    let image = f.image(true);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let result = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(
        result.accepted.get(&0x1200),
        Some(&BTreeSet::from([oracle::Source::RelocatedPointer]))
    );
}

#[test]
fn s3_oracle_accepts_a_relocated_code_immediate() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let result = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(
        result.accepted.get(&0x1200),
        Some(&BTreeSet::from([oracle::Source::CodeImmediate]))
    );
}

#[test]
fn s3_library_accepts_code_immediates_and_their_calls() {
    for opcode in [0x68, 0xb8] {
        let mut f = Fixture::new();
        f.put(0x1000, &[opcode]);
        f.ptr(0x1001, 0x1200);
        f.put(0x1005, &[0xc3]);
        f.branch(0x1200, 0xe8, 0x1400);
        f.put(0x1205, &[0xc3]);
        f.put(0x1400, &[0xc3]);
        let out = f.run(&[0x1000]);
        assert_eq!(accepted(&out), BTreeSet::from([0x1200, 0x1400]));
        assert!(
            out.accepted
                .contains(&(0x1200, Evidence::CodeImmediate { site: 0x1001 }))
        );
        assert!(
            out.accepted
                .contains(&(0x1400, Evidence::DirectCall { site: 0x1200 }))
        );
        f.reloc.remove(&0x1001);
        assert!(accepted(&f.run(&[0x1000])).is_empty());
    }
}

#[test]
fn s3_summary_counts_relocated_root_proposals() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    let out = f.run(&[0x1000]);
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(summary.contains("proposals 1/"), "{summary}");
}

#[test]
fn s3_guard_rejected_immediate_has_no_observed_evidence() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let out = discover_metadata(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        &[],
        true,
    );
    let candidate = out.candidates.iter().find(|c| c.start == 0x1200).unwrap();
    assert_eq!(candidate.reason, Reason::NotInGuardTable);
    assert!(candidate.evidence.is_empty());
}

#[test]
fn s3_code_immediate_is_non_call_support_in_a_tail() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x1200);
    f.branch(0x1005, 0xe9, 0x1200);
    f.put(0x1200, &[0xc3]);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::InsideBody { owner: 0x1000 })
    );
    // A genuine call at the same target grants the call-specific tail exception.
    f.branch(0x1100, 0xe8, 0x1200);
    f.put(0x1105, &[0xc3]);
    let out = f.run(&[0x1000, 0x1100]);
    assert!(accepted(&out).contains(&0x1200));
    assert!(
        out.accepted
            .contains(&(0x1200, Evidence::CodeImmediate { site: 0x1001 }))
    );
    assert!(
        out.accepted
            .contains(&(0x1200, Evidence::DirectCall { site: 0x1100 }))
    );
}

#[test]
fn s3_early_r2_sources_survive_a_root_at_the_same_target() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.push(0x1600, 0x3000);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1200);
    f.ptr(0x3100, 0x1200);
    let out = f.run(&[0x1000]);
    let candidate = out.candidates.iter().find(|c| c.start == 0x1200).unwrap();
    assert_eq!(candidate.reason, Reason::ScopeFunclet { owner: 0x3000 });
    assert!(
        candidate
            .evidence
            .contains(&Evidence::DirectCall { site: 0x1000 })
    );
    assert!(
        candidate
            .evidence
            .contains(&Evidence::RelocatedPointer { site: 0x3100 })
    );
}

/// A call's support survives a direct jump thunk as forwarded evidence.
#[test]
fn s3_oracle_forwards_a_call_through_a_jump_thunk() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1300, 0xe9, 0x1400);
    f.put(0x1400, &[0xc3]);
    let image = f.image(true);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let result = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(
        result.refused.get(&0x1300),
        Some(&oracle::Reason::JumpThunkTarget(0x1400))
    );
    assert_eq!(
        result.accepted.get(&0x1400),
        Some(&BTreeSet::from([oracle::Source::JumpThunkTarget]))
    );
}

#[test]
fn s3_library_forwards_owned_sources_through_jump_thunks() {
    for call in [false, true] {
        let mut f = Fixture::new();
        if call {
            f.branch(0x1000, 0xe8, 0x1300);
        } else {
            f.push(0x1000, 0x1300);
        }
        f.put(0x1005, &[0xc3]);
        f.branch(0x1300, 0xe9, 0x1400);
        f.branch(0x1400, 0xe9, 0x1500);
        f.put(0x1500, &[0xc3]);
        let out = f.run(&[0x1000]);
        assert_eq!(accepted(&out), BTreeSet::from([0x1500]));
        assert_eq!(
            reason(&out, 0x1300),
            Some(Reason::JumpThunkTarget { target: 0x1400 })
        );
        assert_eq!(
            reason(&out, 0x1400),
            Some(Reason::JumpThunkTarget { target: 0x1500 })
        );
        let site = if call { 0x1000 } else { 0x1001 };
        assert!(
            out.accepted
                .contains(&(0x1500, Evidence::JumpThunkTarget { site }))
        );
    }
}

#[test]
fn s3_forwarding_preserves_call_status_for_tail_containment() {
    for call in [false, true] {
        let mut f = Fixture::new();
        if call {
            f.branch(0x1000, 0xe8, 0x1300);
        } else {
            f.push(0x1000, 0x1300);
        }
        f.branch(0x1005, 0xe9, 0x1500);
        f.branch(0x1300, 0xe9, 0x1500);
        f.put(0x1500, &[0xc3]);
        let out = f.run(&[0x1000]);
        assert_eq!(accepted(&out).contains(&0x1500), call);
        if !call {
            assert_eq!(
                reason(&out, 0x1500),
                Some(Reason::InsideBody { owner: 0x1000 })
            );
        }
    }
}

#[test]
fn s3_forwarding_cycle_stops_before_a_third_proposal() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1300, 0xe9, 0x1400);
    f.branch(0x1400, 0xe9, 0x1300);
    let image = f.image(true);
    let work = Rc::new(Work {
        proposal_limit: 2,
        ..Work::for_image(&image, u64::MAX)
    });
    let out = discover_with_work(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(accepted(&out).is_empty());
    assert_eq!(
        reason(&out, 0x1300),
        Some(Reason::JumpThunkTarget { target: 0x1400 })
    );
    assert_eq!(
        reason(&out, 0x1400),
        Some(Reason::JumpThunkTarget { target: 0x1300 })
    );
    assert!(!work.proposal_cut.get());
}

#[test]
fn s3_forwarded_calls_bypass_guard_but_immediates_do_not() {
    for call in [false, true] {
        let mut f = Fixture::new();
        if call {
            f.branch(0x1000, 0xe8, 0x1300);
        } else {
            f.push(0x1000, 0x1300);
        }
        f.put(0x1005, &[0xc3]);
        f.branch(0x1300, 0xe9, 0x1500);
        f.put(0x1500, &[0xc3]);
        let image = f.image(true);
        let out = discover_metadata(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            &[],
            true,
        );
        assert_eq!(accepted(&out).contains(&0x1500), call);
        if !call {
            let candidate = out.candidates.iter().find(|c| c.start == 0x1500).unwrap();
            assert_eq!(candidate.reason, Reason::NotInGuardTable);
            assert!(candidate.evidence.is_empty());
        }
    }
}

#[test]
fn s3_owned_forwarding_is_independent_of_a_refused_cxx_slot() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe9, 0x1600);
    f.put(0x1600, &[0xc3]);
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    let out = f.run(&[0x1000, 0x1100]);
    assert_eq!(
        reason(&out, 0x1400),
        Some(Reason::JumpThunkTarget { target: 0x1600 })
    );
    assert!(
        out.accepted
            .contains(&(0x1600, Evidence::JumpThunkTarget { site: 0x1000 }))
    );
    assert!(
        !out.accepted
            .contains(&(0x1600, Evidence::JumpThunkTarget { site: 0x3034 }))
    );
}

/// Lab: tail_then_call_q1_thunk_inheritance_and_m3_m9i (S2 omits forwarding).
#[test]
fn tail_owned_call_and_discovered_thunk() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe9, 0x1300);
    f.branch(0x1100, 0xe8, 0x1300);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    assert!(accepted(&f.run_s2(&[0x1000, 0x1100])).contains(&0x1300));
    f.branch(0x1300, 0xe9, 0x1400);
    f.put(0x1400, &[0xc3]);
    let out = f.run_s2(&[0x1000, 0x1100]);
    assert_eq!(
        reason(&out, 0x1300),
        Some(Reason::JumpThunkTarget { target: 0x1400 })
    );
    assert!(!accepted(&out).contains(&0x1400));
}

/// Lab: anchored_finally_owns_a_normal_path_call_into_its_interior.
#[test]
fn anchored_finally_owns_the_interior() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.push(0x1200, 0x3000);
    f.branch(0x1205, 0xe8, 0x1700);
    f.branch(0x120a, 0xe8, 0x1402);
    f.put(0x120f, &[0xc3]);
    f.put(0x1400, &[0x90, 0x90, 0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1402),
        Some(Reason::InsideBody { owner: 0x1200 })
    );
}

/// One EH4 record (`__finally` at `handler`) at `table + 16` in `.text`,
/// after a sixteen-byte header, as Windows system DLLs keep their scope
/// tables (X86-FINALLY: section characteristics `0x60000020`).
fn code_scope_table(f: &mut Fixture, table: u32, handler: u32) {
    f.put(table, &[0; 16]);
    f.put(table + 16, &0xffff_fffeu32.to_le_bytes());
    f.put(table + 20, &[0; 4]);
    f.ptr(table + 24, handler);
}

/// X86-FINALLY change 1 (lab `fin_exec_anchor`): an anchored EH4 scope
/// table in an executable, non-writable section is read, so its funclet
/// owns the `__finally` body a normal-path call enters. A writable section
/// still refuses the table.
#[test]
fn fin_anchored_scope_table_in_a_code_section_owns_its_funclet() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.push(0x1200, 0x1800);
    f.branch(0x1205, 0xe8, 0x1700);
    f.branch(0x120a, 0xe8, 0x1402);
    f.put(0x120f, &[0xc3]);
    f.put(0x1400, &[0x90, 0x90, 0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    code_scope_table(&mut f, 0x1800, 0x1400);
    let image = f.image(true);
    let read = seh::eh4(&image, &f.reloc, 0x1800, &mut 0, &Checkpoint::never());
    assert_eq!((read.targets.clone(), read.records), (vec![0x1400], 1));
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1402),
        Some(Reason::InsideBody { owner: 0x1200 })
    );
    let mut w = Fixture::new();
    w.word(WDATA + 16, 0xffff_fffe);
    w.ptr(WDATA + 24, 0x1400);
    let image = w.image(true);
    assert!(seh::eh4(&image, &w.reloc, WDATA, &mut 0, &Checkpoint::never()).refused);
}

/// X86-FINALLY change 2 (lab `fin_exec_scan`): the code-immediate scan reads
/// a scope table in a code section for its EH4 records, so a call target
/// that table names is its funclet, not a start.
#[test]
fn fin_scan_reads_eh4_records_from_a_code_section_table() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    code_scope_table(&mut f, 0x1800, 0x1400);
    assert!(accepted(&f.run(&[0x1000])).contains(&0x1400));
    f.put(0x1200, &[0xb8]);
    f.ptr(0x1201, 0x1800);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1400),
        Some(Reason::ScopeFunclet { owner: 0x1800 })
    );
}

/// X86-FINALLY change 2, its guard (chrome.dll x86 lost two true starts
/// without it): a C++ EH thunk the scan meets as an immediate in a code
/// section is no scope table, and no empty read is kept under its address,
/// so the anchored walk still reaches the FuncInfo behind it and walks its
/// funclet's call.
#[test]
fn fin_scan_never_reads_a_cxx_thunk_as_a_scope_table() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    let out = f.run(&[0x1000, 0x1100]);
    assert!(accepted(&out).contains(&0x1600), "{:?}", out.candidates);
}

/// X86-FINALLY change 3 (lab `fin_funclet_tail`): on a path reached from an
/// anchored SEH scope funclet, a five-byte jump is not a tail call. The
/// funclet owns the shared `__finally` body it jumps to, so the function's
/// normal-path call into that body is inside it (ntdll's
/// `lea eax,[esi+8]; push eax; call RtlLeaveCriticalSection; ret` shape).
#[test]
fn fin_scope_funclet_jump_into_the_finally_body_is_not_a_tail() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.push(0x1200, 0x3000);
    f.branch(0x1205, 0xe8, 0x1700);
    f.branch(0x120a, 0xe8, 0x1500);
    f.put(0x120f, &[0xc3]);
    f.branch(0x1400, 0xe9, 0x1500);
    f.put(0x1500, &[0x90, 0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1500),
        Some(Reason::InsideBody { owner: 0x1200 })
    );
}

/// Lab: r2_fix8_eh4_unreached_parent_and_unreferenced_lookalike.
#[test]
fn fact_reference_is_required_for_eh4() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    assert!(accepted(&f.run(&[0x1000])).contains(&0x1400));
    f.push(0x1200, 0x3000);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1400),
        Some(Reason::ScopeFunclet { owner: 0x3000 })
    );
}

/// Lab: s2a_r2_eh_reads_scopes_and_walks_without_reference_proposals.
#[test]
fn cxx_registration_walks_calls_without_reference_proposals() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    let out = f.run_s2(&[0x1000, 0x1100]);
    assert_eq!(accepted(&out), BTreeSet::from([0x1600]));
    assert!(out.candidates.is_empty());
}

/// Lab: s2a_r2_invalid_anchored_funcinfo_gives_no_evidence.
#[test]
fn strict_funcinfo_rejects_a_late_unrelocated_action() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    f.reloc.remove(&0x3034);
    assert!(!accepted(&f.run(&[0x1000, 0x1100])).contains(&0x1600));
    let image = f.image(true);
    assert!(
        seh::func_info(
            &image,
            &f.reloc,
            0x3000,
            &mut 0,
            &mut false,
            &Checkpoint::never()
        )
        .is_none()
    );
}

/// Lab: s2a_r3_unrelocated_funcinfo_immediate_is_not_a_record.
#[test]
fn handler_mov_requires_relocation_at_plus_one() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    f.reloc.remove(&0x1701);
    assert!(!accepted(&f.run_s2(&[0x1000, 0x1100])).contains(&0x1600));
}

/// Lab: r2_fix5_overlap_blames_the_misaligned_decode_only.
#[test]
fn overlap_blames_only_the_misaligned_start() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1201);
    f.put(0x100a, &[0xc3]);
    f.put(0x1200, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let out = f.run(&[0x1000]);
    assert!(accepted(&out).contains(&0x1200));
    assert_eq!(
        reason(&out, 0x1201),
        Some(Reason::Overlap {
            instruction: 0x1200
        })
    );
}

/// Lab: r2_fix4_invalid_on_an_arm_is_local_but_strong_entry_is_bad.
#[test]
fn bad_arm_is_local_but_bad_entry_is_inconsistent() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x75, 0x3e]);
    f.branch(0x1202, 0xe8, 0x1500);
    f.put(0x1207, &[0xc3]);
    f.put(0x1240, &[0x66; 15]);
    f.put(0x1500, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000])).contains(&0x1200));
    f.put(0x1200, &[0x66; 15]);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::BodyInconsistent { at: 0x1200 })
    );
}

/// Lab: no_relocations_price_is_visible_and_never_promoted.
#[test]
fn no_relocations_is_an_explicit_candidate() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(false);
    let map = FunctionMap::of(&image, None);
    assert!(map.function_starting_at(0x1200).is_none());
    assert_eq!(map.candidates()[0].reason, Reason::NoRelocations);
    assert_eq!(map.diagnostics().by_code("PE0376").len(), 1);
}

#[test]
fn machine_guard_precedes_relocation_guard() {
    // PeImage rejects an ARMNT PE32 before discovery. Test the same domain
    // predicate used at publication, including that hostile header value.
    assert_eq!(
        domain_reason(0x1c4, true, false),
        Some(Reason::MachineNotI386)
    );
    assert_eq!(
        domain_reason(0x1c4, false, false),
        Some(Reason::MachineNotI386)
    );
    assert_eq!(
        domain_reason(0x14c, false, false),
        Some(Reason::NoRelocations)
    );
    assert_eq!(domain_reason(0x14c, true, false), None);
    // C1d part 4: a read the ceiling refused is unjudged, not absent.
    assert_eq!(domain_reason(0x14c, false, true), Some(Reason::NotJudged));
}

/// Lab: budget_and_round_cut_remain_not_judged.
#[test]
fn budget_cut_is_not_judged() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let out = discover_fixed(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::with_limits(20, 100),
    );
    assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
}

/// Lab: r9_is_local_after_call_and_m9b_g.
#[test]
fn r9_after_call_keeps_earlier_calls() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1300);
    f.ptr(0x1205, 0x1500);
    f.put(0x1300, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    assert_eq!(
        accepted(&f.run(&[0x1000])),
        BTreeSet::from([0x1200, 0x1300])
    );
    f.ptr(0x1200, 0x1500);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::BodyInconsistent { at: 0x1200 })
    );
}

/// Lab: support_cycles_are_reachability_not_containment_m9j and
/// containment_repeats_scc_and_demoted_owners_do_not_own_m9d_f.
#[test]
fn containment_cycle_keeps_the_lowest_source_component() {
    let live = BTreeSet::from([1, 2, 3, 4]);
    let graph = BTreeMap::from([
        (1, BTreeSet::from([2])),
        (2, BTreeSet::from([1, 3])),
        (3, BTreeSet::from([4])),
        (4, BTreeSet::from([3])),
    ]);
    let (demoted, cycles, pending) =
        containment(&live, &graph, &BTreeSet::new(), &Checkpoint::never());
    assert_eq!(demoted, BTreeMap::from([(2, 1), (4, 3)]));
    assert_eq!(cycles, 2);
    assert!(pending.is_empty());
}

#[test]
fn s3_evidence_is_inferred() {
    use crate::evidence::Tier;
    use crate::function_map::{Function, FunctionCode, Name, NameSource};
    for evidence in [
        Evidence::CodeImmediate { site: 0x1001 },
        Evidence::JumpThunkTarget { site: 0x1002 },
    ] {
        let function = Function {
            start: 0x1200,
            extent: None,
            fragments: Vec::new(),
            name: Name::Synthetic,
            source: NameSource::Address,
            aliases: Vec::new(),
            evidence: vec![evidence],
            code: FunctionCode::Native,
        };
        assert_eq!(function.tier(), Tier::Inferred);
    }
}

/// Review C LOW-4(a), finished by X86-REVIEW-D-FIXES: a function whose
/// evidence is one kind alone has the tier production gives that kind, seed
/// by seed. Proven is a table or format record naming the start (`.pdata`,
/// a fragment, a vtable slot, a .NET method row, and the seeds that name
/// function starts); Inferred is code shape alone, and the three Guard
/// tables that list continuation, IAT and longjmp targets rather than
/// function starts. Every arm below must be reached by the samples, so a
/// kind the samples lose is red rather than skipped.
#[test]
fn a_function_with_one_kind_of_evidence_has_the_tier_production_gives_it() {
    use crate::evidence::Tier;
    use crate::function_map::{Function, FunctionCode, Name, NameSource, fingerprint};
    use crate::pe_seeds::EntryKind;
    fn seed_tier(seed: &EntryKind) -> (&'static str, Tier) {
        match seed {
            EntryKind::EntryPoint => ("EntryPoint", Tier::Proven),
            EntryKind::DllMain => ("DllMain", Tier::Proven),
            EntryKind::TlsCallback => ("TlsCallback", Tier::Proven),
            EntryKind::GuardCfFunction { .. } => ("GuardCfFunction", Tier::Proven),
            EntryKind::SeHandler => ("SeHandler", Tier::Proven),
            EntryKind::Export { .. } => ("Export", Tier::Proven),
            EntryKind::ScopeFilter => ("ScopeFilter", Tier::Proven),
            EntryKind::ScopeHandler => ("ScopeHandler", Tier::Proven),
            EntryKind::CxxFunclet { .. } => ("CxxFunclet", Tier::Proven),
            EntryKind::ExceptionHandler => ("ExceptionHandler", Tier::Proven),
            EntryKind::GuardEhContinuation => ("GuardEhContinuation", Tier::Inferred),
            EntryKind::GuardAddressTakenIatEntry => ("GuardAddressTakenIatEntry", Tier::Inferred),
            EntryKind::GuardLongJumpTarget => ("GuardLongJumpTarget", Tier::Inferred),
        }
    }
    let mut function = Function {
        start: 0x1000,
        extent: None,
        fragments: Vec::new(),
        name: Name::Synthetic,
        source: NameSource::Address,
        aliases: Vec::new(),
        evidence: Vec::new(),
        code: FunctionCode::Native,
    };
    let mut reached = std::collections::BTreeSet::new();
    let seeds = fingerprint::samples::entry_kinds();
    let evidence = fingerprint::samples::evidence()
        .into_iter()
        .chain(seeds.iter().cloned().map(Evidence::Seed));
    for evidence in evidence {
        let (kind, expected) = match &evidence {
            Evidence::Pdata { .. } => ("Pdata", Tier::Proven),
            Evidence::Fragment { .. } => ("Fragment", Tier::Proven),
            Evidence::VtableSlot { .. } => ("VtableSlot", Tier::Proven),
            Evidence::MethodDef { .. } => ("MethodDef", Tier::Proven),
            Evidence::Seed(seed) => seed_tier(seed),
            Evidence::DirectCall { .. } => ("DirectCall", Tier::Inferred),
            Evidence::RelocatedPointer { .. } => ("RelocatedPointer", Tier::Inferred),
            Evidence::CodeImmediate { .. } => ("CodeImmediate", Tier::Inferred),
            Evidence::JumpThunkTarget { .. } => ("JumpThunkTarget", Tier::Inferred),
            Evidence::ImportThunk { .. } => ("ImportThunk", Tier::Inferred),
            Evidence::DelayLoadStub { .. } => ("DelayLoadStub", Tier::Inferred),
        };
        reached.insert(kind);
        function.evidence = vec![evidence];
        assert_eq!(function.tier(), expected, "{kind}");
    }
    // Ten evidence kinds besides `Seed`, and thirteen seed kinds.
    assert_eq!(reached.len(), 23, "the samples lost a kind: {reached:?}");
    function.evidence = vec![
        Evidence::DirectCall { site: 0x1000 },
        Evidence::Seed(EntryKind::SeHandler),
    ];
    assert_eq!(
        function.tier(),
        Tier::Proven,
        "a call target a table also names is Proven"
    );
    // Task X86-REVIEWFIX (adversarial review Low 4): the thunk itself, as
    // the doc states it: Inferred alone, Proven when a table names it too.
    function.evidence = vec![Evidence::ImportThunk { iat_rva: 0x2000 }];
    assert_eq!(function.tier(), Tier::Inferred, "a code-shape thunk");
    function.evidence = vec![
        Evidence::ImportThunk { iat_rva: 0x2000 },
        Evidence::Seed(EntryKind::Export { ordinal: 1 }),
    ];
    assert_eq!(
        function.tier(),
        Tier::Proven,
        "a thunk an export names is Proven"
    );
}

/// Lab: r5_cxx_* structural validators; every malformed table is atomic.
#[test]
fn funcinfo_checks_all_records_without_partial_results() {
    for (field, value) in [
        (0x3040, 1),
        (0x3044, 1),
        (0x3044, 2),
        (0x3030, 2),
        (0x3048, 3),
        (0x3030, 0xffff_fffe),
        (0x306c, 0),
    ] {
        let mut f = Fixture::cxx();
        f.word(field, value);
        let image = f.image(true);
        assert!(
            seh::func_info(
                &image,
                &f.reloc,
                0x3000,
                &mut 0,
                &mut false,
                &Checkpoint::never()
            )
            .is_none(),
            "{field:x}"
        );
    }
    let mut f = Fixture::cxx();
    f.word(0x3048, 2); // catchHigh may equal maxState.
    let image = f.image(true);
    let records = seh::func_info(
        &image,
        &f.reloc,
        0x3000,
        &mut 0,
        &mut false,
        &Checkpoint::never(),
    )
    .unwrap();
    assert_eq!(records, vec![(0x3034, 0x1400), (0x306c, 0x1500)]);
    let mut spent = MAX_SCOPE_RECORDS_PER_IMAGE;
    assert!(
        seh::func_info(
            &image,
            &f.reloc,
            0x3000,
            &mut spent,
            &mut false,
            &Checkpoint::never()
        )
        .is_none()
    );
    assert_eq!(spent, MAX_SCOPE_RECORDS_PER_IMAGE);
}

#[test]
fn eh4_bad_level_and_unrelocated_handler_are_not_records() {
    let mut f = Fixture::new();
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    let image = f.image(true);
    let read = seh::eh4(&image, &f.reloc, 0x3000, &mut 0, &Checkpoint::never());
    assert_eq!(read.targets, vec![0x1400]);
    assert_eq!(read.records, 1);
    f.word(0x3010, 0);
    let image = f.image(true);
    assert!(seh::eh4(&image, &f.reloc, 0x3000, &mut 0, &Checkpoint::never()).refused);
    f.word(0x3010, 0xffff_fffe);
    f.reloc.remove(&0x3018);
    let image = f.image(true);
    assert!(seh::eh4(&image, &f.reloc, 0x3000, &mut 0, &Checkpoint::never()).refused);
}

/// Lab: actual_mutual_containment_keeps_lowest_and_names_the_cycle.
#[test]
fn mutually_reaching_called_starts_keep_lowest_and_demote_dependents() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1300);
    f.put(0x100a, &[0xc3]);
    f.put(0x1200, &[0x0f, 0x85]);
    f.put(0x1202, &0xfau32.to_le_bytes());
    f.branch(0x1206, 0xe8, 0x1400);
    f.put(0x120b, &[0xc3]);
    f.put(0x1300, &[0x0f, 0x85]);
    f.put(0x1302, &0xffff_fefau32.to_le_bytes());
    f.branch(0x1306, 0xe8, 0x1500);
    f.put(0x130b, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert!(accepted(&out).contains(&0x1200));
    assert_eq!(
        reason(&out, 0x1300),
        Some(Reason::InsideBody { owner: 0x1200 })
    );
    // Both arms are within the kept owner's union walk, so their genuine
    // callees remain supported independently of the demoted entry.
    assert!(accepted(&out).contains(&0x1400));
    assert!(accepted(&out).contains(&0x1500));
}

fn summary_number(out: &Output, name: &str) -> u64 {
    let message = &out.diagnostics.by_code("PE0370")[0].message;
    message
        .split_once(name)
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// Lab: call_discovery_publication_is_immutable_within_a_round.
#[test]
fn known_snapshot_tail_boundary_is_immutable() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.put(0x1100, &[0x90]);
    f.branch(0x1101, 0xe9, 0x1400);
    f.put(0x1400, &[0x90; 128]);
    f.put(0x1480, &[0xc3]);
    let image = f.image(true);
    let roots = BTreeSet::from([0x1000, 0x1100]);
    let a = discover_ordered(
        &image,
        &roots,
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
    );
    let b = discover_ordered(
        &image,
        &roots,
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        true,
    );
    assert_eq!(a.accepted, b.accepted);
    assert_eq!(a.candidates, b.candidates);
    assert_eq!(
        summary_number(&a, "walk_bytes="),
        summary_number(&b, "walk_bytes=")
    );
}

fn table_fixture() -> Fixture {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x1800);
    f.ptr(0x1800, 0x1400);
    f.ptr(0x1804, 0x1420);
    f.branch(0x1400, 0xe8, 0x1500);
    f.put(0x1405, &[0xc3]);
    f.put(0x1420, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    f
}

/// Lab: resolved_text_table_is_immutable_within_a_round_in_both_walk_orders.
#[test]
fn table_data_is_published_between_rounds_only() {
    let mut f = table_fixture();
    f.branch(0x17fb, 0xe8, 0x1500);
    let image = f.image(true);
    let roots = BTreeSet::from([0x1200, 0x17fb]);
    let mut ab = Budget::for_image(&image);
    let mut bb = Budget::for_image(&image);
    let a = discover_ordered(&image, &roots, &mut ab, &Checkpoint::never(), false);
    let b = discover_ordered(&image, &roots, &mut bb, &Checkpoint::never(), true);
    assert_eq!(a.accepted, b.accepted);
    assert_eq!(a.candidates, b.candidates);
    assert_eq!(ab.decoded, bb.decoded);
}

/// Lab: a_proposal_into_resolved_text_table_is_data_not_code, adapted to
/// S2's sole proposal source, a direct call instead of an immediate.
#[test]
fn a_direct_call_into_a_resolved_table_is_data() {
    let mut f = table_fixture();
    f.branch(0x1000, 0xe8, 0x1800);
    assert_eq!(
        reason(&f.run(&[0x1000, 0x1200]), 0x1800),
        Some(Reason::Data)
    );
}

/// Lab: known_direct_call_tail_stop_bounds_repeated_work_and_m10.
#[test]
fn known_direct_call_tail_stop_bounds_walk_work() {
    let mut f = Fixture::new();
    for (at, target) in [(0x1000, 0x1200), (0x1005, 0x1300), (0x100a, 0x1400)] {
        f.branch(at, 0xe8, target);
    }
    f.put(0x100f, &[0xc3]);
    for at in [0x1200, 0x1300] {
        f.put(at, &[0x90]);
        f.branch(at + 1, 0xe9, 0x1400);
    }
    f.put(0x1400, &[0x90; 0x200]);
    f.put(0x1600, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert_eq!(accepted(&out), BTreeSet::from([0x1200, 0x1300, 0x1400]));
    assert_eq!(summary_number(&out, "walk_bytes="), 16 + 6 + 6 + 513);
}

/// Lab: real_recursive_pair_lives_with_a_table_proposer_and_dies_with_garbage.
#[test]
fn unsupported_recursive_pair_cannot_support_itself() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1400);
    f.put(0x1205, &[0xc3]);
    f.branch(0x1400, 0xe8, 0x1500);
    f.put(0x1405, &[0xc3]);
    f.branch(0x1500, 0xe8, 0x1400);
    f.put(0x1505, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000])).is_superset(&BTreeSet::from([0x1400, 0x1500])));
    f.branch(0x1005, 0xe8, 0x1100);
    f.put(0x100a, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1150);
    f.put(0x1105, &[0xc3]);
    f.branch(0x1150, 0xe8, 0x11ff);
    f.put(0x1155, &[0xc3]);
    f.put(0x11ff, &[0xb8]);
    let out = f.run(&[0x1000]);
    assert!(matches!(
        reason(&out, 0x1400),
        Some(Reason::ProposerDemoted { .. })
    ));
    assert!(matches!(
        reason(&out, 0x1500),
        Some(Reason::ProposerDemoted { .. })
    ));
}

#[test]
fn scope_reader_stops_at_64_records_and_charges_each_visit() {
    let mut f = Fixture::new();
    for n in 0..65 {
        f.word(0x3010 + n * 12, 0xffff_fffe);
        f.ptr(0x3018 + n * 12, 0x1400);
    }
    let image = f.image(true);
    let mut visits = 0;
    let read = seh::eh4(&image, &f.reloc, 0x3000, &mut visits, &Checkpoint::never());
    assert_eq!(read.records, 64);
    assert_eq!(visits, 64);
    let mut visits = MAX_SCOPE_RECORDS_PER_IMAGE - 1;
    let read = seh::eh4(&image, &f.reloc, 0x3000, &mut visits, &Checkpoint::never());
    assert_eq!(read.records, 1);
    assert!(read.cut);
    assert_eq!(visits, MAX_SCOPE_RECORDS_PER_IMAGE);
}

#[test]
fn unsupported_machine_header_is_refused_before_discovery() {
    let mut bytes = test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, vec![0xc3])],
        &[],
        0x1000,
    );
    bytes[0x44..0x46].copy_from_slice(&0x1c4u16.to_le_bytes());
    assert!(PeImage::load(&bytes).is_err());
    let machine = u16::from_le_bytes([bytes[0x44], bytes[0x45]]);
    assert_eq!(
        domain_reason(machine, true, false),
        Some(Reason::MachineNotI386)
    );
}

#[test]
fn an_unseeded_iat_thunk_has_the_r4_reason() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x25]);
    f.ptr(0x1202, 0x3da0);
    for (at, value) in [
        (0x3d00, 0x3d80),
        (0x3d0c, 0x3d50),
        (0x3d10, 0x3da0),
        (0x3d80, 0x8000_0001),
        (0x3da0, 0x8000_0001),
    ] {
        f.word(at, value);
    }
    f.data[0xd50..0xd5d].copy_from_slice(b"kernel32.dll\0");
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::ImportThunk { iat_rva: 0x3da0 })
    );
}

#[test]
fn an_oversized_jump_table_is_cut_at_the_frozen_limit() {
    let mut f = Fixture::new();
    f.data.resize(0x3000, 0);
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x4000);
    f.put(0x1400, &[0xc3]);
    for n in 0..1025 {
        f.ptr(0x4000 + n * 4, 0x1400);
    }
    let out = f.run(&[0x1000]);
    assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
    assert_eq!(out.diagnostics.by_code("PE0373").len(), 1);
    assert!(
        out.diagnostics.by_code("PE0370")[0]
            .message
            .contains("maximum read 1024")
    );
}

#[test]
fn a_call_chain_reaching_the_round_limit_is_named() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    for n in 0..70 {
        let at = 0x1100 + n * 16;
        f.branch(at, 0xe8, at + 16);
        f.put(at + 5, &[0xc3]);
    }
    f.put(0x1100 + 70 * 16, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert_eq!(out.diagnostics.by_code("PE0375").len(), 1);
    assert!(out.candidates.iter().any(|c| c.reason == Reason::NotJudged));
}

#[test]
fn round_stamps_expire_the_memo_and_preserve_relocations() {
    let image = Fixture::new().image(true);
    let checkpoint = Checkpoint::never();
    let mut bits = Bits::new(Bits::chunks(&image, &checkpoint));
    bits.set(0x1000);
    let mut decoded = Decoded::default();
    let id = decoded.id(0x1000);
    let hole = decoded.id(0x0800_0000);
    decoded.set_memo(id);
    decoded.set_memo(hole);
    assert!(decoded.memo(id) && decoded.memo(hole));
    decoded.next_round();
    assert!(bits.get(0x1000));
    assert!(!decoded.memo(id) && !decoded.memo(hole));
}

/// Lab: jump_table_consumption_late_owner_and_permutation_m7.
#[test]
fn jump_tables_in_code_or_data_follow_cases_without_proposing_labels() {
    for table in [0x1800, 0x3000] {
        let mut f = table_fixture();
        f.ptr(0x1203, table);
        f.ptr(table, 0x1400);
        f.ptr(table + 4, 0x1420);
        let out = f.run(&[0x1000]);
        assert_eq!(accepted(&out), BTreeSet::from([0x1200, 0x1500]));
        let expected = (table == 0x3000).then_some(Reason::Data);
        assert_eq!(reason(&out, 0x1400), expected);
        assert_eq!(reason(&out, 0x1420), expected);
    }
}

/// Lab: r4_weak_edges_cannot_manufacture_strong_conflicts and
/// r4_table_edges_inherit_the_source_weakness.
#[test]
fn weak_branches_and_tables_do_not_create_strong_decode_conflicts() {
    for branch in [0x75, 0xeb, 0xe9, 0xff] {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1200);
        f.put(0x1005, &[0xc3]);
        f.branch(0x1200, 0xe8, 0x1500);
        f.put(0x1500, &[0xeb, 0xfe]);
        match branch {
            0xe9 => f.branch(0x1205, branch, 0x1240),
            0xff => {
                f.put(0x1205, &[0xff, 0x24, 0x85]);
                f.ptr(0x1208, 0x3000);
                f.ptr(0x3000, 0x1240);
            }
            _ => f.put(0x1205, &[branch, 0x39]),
        }
        if branch != 0xff {
            f.put(0x120a, &[0xc3]);
        }
        f.put(0x1240, &[0x75, 1, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
        assert!(accepted(&f.run(&[0x1000])).contains(&0x1200), "{branch:x}");
    }
}

/// Lab: r4_strong_branch_still_dominates_weak_fallthrough.
#[test]
fn strong_branch_ownership_dominates_weak_fallthrough() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 5]);
    f.branch(0x1002, 0xe8, 0x1300);
    f.put(0x1007, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1007);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xeb, 0xfe]);
    assert_eq!(
        reason(&f.run(&[0x1000, 0x1100]), 0x1007),
        Some(Reason::InsideBody { owner: 0x1000 })
    );
}

/// Lab: r7_strength_is_a_decoded_start_not_a_covered_byte.
#[test]
fn strength_belongs_to_instruction_starts_not_covered_bytes() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x75, 14]);
    f.branch(0x1202, 0xe8, 0x1500);
    f.put(0x1500, &[0xeb, 0xfe]);
    f.put(0x1207, &[0xe3, 9, 0xc3]);
    f.put(0x1210, &[0x89, 0x45, 0xe4, 0x83, 0xc0, 1, 0xc3]);
    assert!(accepted(&f.run(&[0x1000])).contains(&0x1200));
    f.put(0x1202, &[0xe3, 14, 0xc3]);
    assert!(matches!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::BodyInconsistent { .. })
    ));
}

/// Lab: s2a_cross_owner_weak_start_is_not_strong_conflict_evidence.
#[test]
fn cross_owner_weak_decode_cannot_borrow_strong_byte_coverage() {
    let mut f = Fixture::new();
    for (root, target) in [(0x1000, 0x1200), (0x1100, 0x1400)] {
        f.branch(root, 0xe8, target);
        f.put(root + 5, &[0xc3]);
    }
    f.put(0x1200, &[0x90; 16]);
    f.put(0x1210, &[0x89, 0x45, 0xe4, 0x83, 0xc0, 1, 0xc3]);
    f.put(0x1400, &[0x75, 14]);
    f.branch(0x1402, 0xe8, 0x1500);
    f.put(0x1407, &[0x0f, 0x84]);
    f.put(0x1409, &(0x1212i32 - 0x140d).to_le_bytes());
    f.put(0x140d, &[0xc3]);
    f.branch(0x1410, 0xe9, 0x1210);
    f.put(0x1500, &[0xeb, 0xfe]);
    assert!(accepted(&f.run(&[0x1000, 0x1100])).is_superset(&BTreeSet::from([0x1200, 0x1400])));
}

/// Lab: late_owner_demotes_an_early_start_and_m9d, using S2 DirectCall.
#[test]
fn a_later_owner_demotes_a_called_start_reached_by_jcc() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.branch(0x1005, 0xe8, 0x1100);
    f.put(0x100a, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1200);
    f.put(0x1105, &[0xc3]);
    f.put(0x1200, &[0x0f, 0x85]);
    f.put(0x1202, &(0x1400i32 - 0x1206).to_le_bytes());
    f.put(0x1206, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1400),
        Some(Reason::InsideBody { owner: 0x1200 })
    );
}

/// Lab: cooperative_cancellation_is_visible. No timing or ask ratchet.
#[test]
fn a_cancelled_discovery_obeys_the_shared_checkpoint() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let mut f = Fixture::new();
    f.put(0x1000, &[0x90; 0x800]);
    let image = f.image(true);
    let asks = Arc::new(AtomicUsize::new(0));
    let calls = asks.clone();
    let probe: crate::cancel::CancelProbe =
        Arc::new(move || calls.fetch_add(1, Ordering::Relaxed) > 0);
    let checkpoint = Checkpoint::new(Some(&probe));
    let _ = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &checkpoint,
    );
    assert!(checkpoint.was_cancelled());
    assert!(asks.load(Ordering::Relaxed) >= 2);
}

#[test]
fn sparse_code_bitmaps_do_not_allocate_declared_virtual_size() {
    let mut file = test_image::build_file(
        false,
        &[(".text", 0x1000, test_image::CODE, vec![0xc3])],
        &[],
        0x1000,
    );
    file[0x138 + 8..0x138 + 12].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    file[0x58 + 56..0x58 + 60].copy_from_slice(&0x1000_2000u32.to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let bits = Bits::new(Bits::chunks(&image, &Checkpoint::never()));
    let words: usize = bits.runs.iter().map(|r| r.2.len()).sum();
    assert!(
        words <= file.len().div_ceil(64),
        "only present bytes get bitmap words"
    );
}

#[test]
fn dense_owner_intervals_keep_the_lowest_sled_start_at_budget_800() {
    let mut f = Fixture::new();
    for n in 0..100 {
        f.branch(0x1000 + n * 5, 0xe8, 0x1300 + n);
    }
    f.put(0x1000 + 500, &[0xc3]);
    f.put(0x1300, &[0x90; 100]);
    f.put(0x1364, &[0xc3]);
    let image = f.image(true);
    let out = discover_fixed(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::with_limits(800, 1000),
    );
    assert_eq!(accepted(&out), BTreeSet::from([0x1300]));
    assert_eq!(out.candidates.len(), 99);
    assert_eq!(
        decisions(&out),
        lab_decisions(&lab(&image, &[0x1000], Some(800), 0))
    );
    assert!(
        out.candidates
            .iter()
            .any(|c| c.reason == Reason::InsideBody { owner: 0x1300 })
    );
    assert!(!out.usage.bounds["relation_visits"].bound);
}

/// Lab: hlt_terminates_the_walk.
#[test]
fn hlt_does_not_offer_the_call_after_it() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xf4]);
    f.branch(0x1001, 0xe8, 0x1300);
    f.put(0x1300, &[0xc3]);
    let image = f.image(true);
    let mut budget = Budget::for_image(&image);
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut budget,
        &Checkpoint::never(),
    );
    assert_eq!(budget.decoded, 1);
    assert!(out.accepted.is_empty() && out.candidates.is_empty());
}

/// Lab: stronger_path_reuses_the_same_walk_decode_and_budget.
#[test]
fn stronger_path_reuses_a_charged_instruction() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 14]);
    f.branch(0x1002, 0xe8, 0x1300);
    f.put(0x1007, &[0xeb, 0x17]);
    f.put(0x1010, &[0x90, 0xeb, 0x0d]);
    f.put(0x1020, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    let image = f.image(true);
    let mut budget = Budget::with_limits(29, 100);
    let out = discover_fixed(&image, &BTreeSet::from([0x1000]), &mut budget);
    assert!(accepted(&out).contains(&0x1300));
    assert_eq!(budget.decoded, 15);
}

/// Lab: r2_fix7_invalid_last_decode_keeps_its_rule_instead_of_budget_reason.
#[test]
fn an_invalid_last_decode_keeps_its_specific_refusal() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x90]);
    f.put(0x1201, &[0x66; 15]);
    let image = f.image(true);
    let mut budget = Budget::with_limits(23, 100);
    let out = discover_fixed(&image, &BTreeSet::from([0x1000]), &mut budget);
    assert_eq!(budget.decoded, 23);
    assert_eq!(
        reason(&out, 0x1200),
        Some(Reason::BodyInconsistent { at: 0x1201 })
    );
}

/// Lab: r3_invalid_decode_after_call_is_local_but_branch_conflict_is_separate.
#[test]
fn an_invalid_after_call_decode_keeps_the_entry_and_prior_calls() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1400);
    f.put(0x1205, &[0x66; 15]);
    f.put(0x1400, &[0xc3]);
    assert_eq!(
        accepted(&f.run(&[0x1000])),
        BTreeSet::from([0x1200, 0x1400])
    );
}

/// Lab: a_decode_refused_by_r9_cannot_supply_overlap_evidence_against_a_real_start.
#[test]
fn a_decode_refused_by_r9_supplies_no_overlap_witness() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xc3]);
    f.branch(0x12fa, 0xe8, 0x1400);
    f.put(0x12ff, &[0x66]);
    f.put(0x1300, &[0xb8]);
    f.ptr(0x1301, 0x3200);
    f.put(0x1305, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000, 0x12fa])).contains(&0x1300));
}

/// Lab: containment_reason_uses_lowest_surviving_owner_even_if_it_is_decided_later.
#[test]
fn containment_witness_is_the_lowest_surviving_owner() {
    let live = BTreeSet::from([2, 3, 4, 5, 6]);
    let graph = BTreeMap::from([
        (4, BTreeSet::from([5])),
        (5, BTreeSet::from([2])),
        (2, BTreeSet::from([6])),
        (3, BTreeSet::from([6])),
    ]);
    let (demoted, _, pending) = containment(&live, &graph, &BTreeSet::new(), &Checkpoint::never());
    assert!(pending.is_empty());
    assert_eq!(demoted.get(&6), Some(&2));
}

/// Lab: w_excludes_weak_instructions_from_overlap_evidence.
#[test]
fn weak_instructions_do_not_supply_cross_owner_overlap() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1300);
    f.put(0x1005, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    f.branch(0x1100, 0xe8, 0x1006);
    f.put(0x1105, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    assert!(accepted(&f.run(&[0x1000, 0x1100])).contains(&0x1006));
}

/// Lab: r2_fix5_overlap_beats_insidebody_from_another_live_owner.
#[test]
fn overlap_beats_containment_from_a_different_surviving_owner() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x0f, 0x85]);
    f.put(0x1002, &(0x1201i32 - 0x1006).to_le_bytes());
    f.branch(0x1006, 0xe8, 0x1200);
    f.branch(0x100b, 0xe8, 0x1201);
    f.put(0x1010, &[0xc3]);
    f.put(0x1200, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1201),
        Some(Reason::Overlap {
            instruction: 0x1200
        })
    );
}

fn seeds(image: &PeImage, roots: &[u32]) -> FunctionMap {
    use crate::function_map::{Function, FunctionCode, FunctionMapFingerprint, Name, NameSource};
    let functions = roots
        .iter()
        .map(|&start| Function {
            start,
            extent: None,
            fragments: Vec::new(),
            name: Name::Synthetic,
            source: NameSource::Address,
            aliases: Vec::new(),
            evidence: vec![Evidence::Seed(crate::pe_seeds::EntryKind::DllMain)],
            code: FunctionCode::Native,
        })
        .collect();
    FunctionMap {
        base: image.base(),
        is_64_bit: false,
        functions,
        candidates: Vec::new(),
        data: Vec::new(),
        ranges: Vec::new(),
        data_segments: Vec::new(),
        work: 0,
        diagnostics: Diagnostics::new(),
        managed: None,
        fingerprint: FunctionMapFingerprint::UNSET,
        x86_discovery: None,
    }
    .sealed()
}
fn lab(image: &PeImage, roots: &[u32], bytes: Option<u64>, scope: u64) -> oracle::ResultSet {
    let mut variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "S2-eh")
        .unwrap();
    // X86-FINALLY: the S2 domain under the decision rules (the revision's
    // fin-tail switches): scope tables in code sections, read by the
    // anchored walk and by the immediate scan, and an SEH funclet's jump is
    // not a tail. The library runs those rules in every domain.
    variant.fin_exec_anchor = true;
    variant.fin_exec_scan = true;
    variant.fin_funclet_tail = true;
    // X86-NOCF-D2: and the nocf-abdl rules the library runs, in every
    // domain (in this one the code-immediate rules (b) and (l) have no
    // source to act on, as in the laboratory). X86-NOCF-D2a: rule (a), the
    // register switch with a proven bound, too.
    variant.nocf_eh3 = true;
    variant.nocf_cont = true;
    variant.nocf_lea = true;
    variant.nocf_reg_bounded = true;
    // X86-SHADOW-K: and nocf-k's table read under each reader's own cap.
    variant.nocfk_cap_key = true;
    variant.bytes = bytes;
    variant.cxx_scope_start = scope;
    oracle::run(image, &seeds(image, roots), variant, &mut || false).unwrap()
}
fn decisions(
    out: &Output,
) -> (
    BTreeSet<u32>,
    BTreeMap<u32, String>,
    BTreeMap<u32, &'static str>,
) {
    (
        accepted(out),
        out.candidates
            .iter()
            .map(|c| {
                (
                    c.start,
                    format!("{:?}", c.reason)
                        .replace(" { owner: ", "(")
                        .replace(" { proposer: ", "(")
                        .replace(" { instruction: ", "(")
                        .replace(" { target: ", "(")
                        .replace(" { iat_rva: ", "(")
                        .replace(" { at: ", "(")
                        .replace(" }", ")"),
                )
            })
            .collect(),
        out.rules.clone(),
    )
}
fn lab_decisions(
    out: &oracle::ResultSet,
) -> (
    BTreeSet<u32>,
    BTreeMap<u32, String>,
    BTreeMap<u32, &'static str>,
) {
    (
        out.accepted.keys().copied().collect(),
        out.refused
            .iter()
            .map(|(&at, r)| (at, format!("{r:?}")))
            .collect(),
        out.rule.clone(),
    )
}
/// The consumer's rule (task X86-DUMP-BOUNDS fix 3): a row the trace calls
/// bound is a cut, and a consumer without a trace learns of it from a
/// `Degraded` diagnostic. Every fixture that goes through [`compare_lab`] is
/// held to it.
fn every_cut_is_degraded(out: &Output) {
    let cuts: Vec<_> = out
        .usage
        .bounds
        .iter()
        .filter(|(_, row)| row.bound)
        .map(|(&name, _)| name)
        .collect();
    let degraded = out
        .diagnostics
        .entries
        .iter()
        .any(|d| d.severity == crate::diagnostics::Severity::Degraded);
    assert!(
        cuts.is_empty() || degraded,
        "cut at {cuts:?} with no Degraded diagnostic"
    );
}
fn compare_lab(f: &Fixture, roots: &[u32], bytes: Option<u64>, scope: u64) -> Output {
    compare_lab_image(&f.image(true), roots, bytes, scope)
}
fn compare_lab_image(image: &PeImage, roots: &[u32], bytes: Option<u64>, scope: u64) -> Output {
    let mut budget = bytes.map_or_else(
        || Budget::for_image(image),
        |b| Budget::with_limits(b, crate::limits::MAX_FUNCTION_CANDIDATES),
    );
    // An image's own budget gets the production limits, relative to it; a
    // test-sized byte budget (far below any image's 1 MiB floor) keeps the
    // constants, so a shared-budget cut is what such a fixture measures.
    let mut work = if bytes.is_none() {
        Work::for_image(image, budget.byte_limit)
    } else {
        Work::new()
    };
    work.s2_sources = true;
    let out = discover_with_work(
        image,
        &roots.iter().copied().collect(),
        &mut budget,
        &Checkpoint::never(),
        false,
        Rc::new(work),
        scope,
    );
    every_cut_is_degraded(&out);
    let oracle = lab(image, roots, bytes, scope);
    assert_eq!(decisions(&out), lab_decisions(&oracle));
    assert_eq!(
        out.usage.bounds["decode_bytes"].used, oracle.decoded,
        "shared decode cut point"
    );
    assert_eq!(
        out.usage.scope_visits, oracle.scope_records_read,
        "shared scope cut point"
    );
    assert_eq!(
        out.usage.bounds["promotion_rounds"].used, oracle.rounds as u64,
        "shared round point"
    );
    out
}

fn round_observable_differences(
    trace: &[validation::RoundTrace],
    expected: &oracle::ResultSet,
) -> Vec<serde_json::Value> {
    let mut states = BTreeMap::new();
    let mut walked = BTreeSet::new();
    let mut differences = Vec::new();
    assert_eq!(
        trace.len(),
        expected.round_state.len(),
        "all round boundaries"
    );
    for (actual, round) in trace.iter().zip(&expected.round_state) {
        assert_eq!(actual.round, round["round"].as_u64().unwrap() as usize);
        for at in round["new_walks"].as_array().unwrap() {
            walked.insert(at.as_u64().unwrap() as u32);
        }
        for flip in round["flips"].as_array().expect("lab flips") {
            states.insert(flip["rva"].as_u64().unwrap() as u32, flip["new"].clone());
        }
        let tuple = |n: &Node| {
            serde_json::json!({"accepted":n.accepted,"viable":n.viable,"call_like":n.call,
            "reason":n.reason.map(|r|format!("{r:?}").replace(" { owner: ","(").replace(" { proposer: ","(").replace(" { instruction: ","(").replace(" { target: ","(").replace(" { iat_rva: ","(").replace(" { at: ","(").replace(" }",")"))})
        };
        for at in actual
            .nodes
            .keys()
            .chain(states.keys())
            .copied()
            .collect::<BTreeSet<_>>()
        {
            let got = actual.nodes.get(&at).map(tuple);
            let want=states.get(&at).map(|n|serde_json::json!({"accepted":n["accepted"],"viable":n["viable"],"call_like":n["call_like"],"reason":n["reason"]}));
            if got != want {
                differences.push(serde_json::json!({"kind":"round_decision","round":actual.round,"rva":at,"actual":got,"expected":want}));
            }
        }
        let want_pending: BTreeSet<_> = states
            .iter()
            .filter_map(|(&at, n)| (n["accepted"] == true && !walked.contains(&at)).then_some(at))
            .collect();
        assert_eq!(
            actual.pending.iter().copied().collect::<BTreeSet<_>>(),
            want_pending,
            "round {} pending/cut consequence",
            actual.round
        );
        let want_cut: BTreeSet<_> = states
            .iter()
            .filter_map(|(&at, n)| (n["reason"] == "NotJudged").then_some(at))
            .collect();
        let got_cut: BTreeSet<_> = actual
            .nodes
            .iter()
            .filter_map(|(&at, n)| (n.reason == Some(Reason::NotJudged)).then_some(at))
            .collect();
        assert_eq!(
            got_cut, want_cut,
            "round {} NotJudged cut point",
            actual.round
        );
    }
    if let Some(last) = trace.last() {
        eprintln!(
            "x86 trace: rounds={} final_demotions={:?}",
            trace.len(),
            last.demotions
        );
    }
    // Lab cycle_choices is replaced on every round; support_residue is cumulative.
    for (kind, actual, expected) in [
        (
            "cycles",
            trace.last().map_or(0, |r| r.cycles),
            expected.containment_cycles,
        ),
        (
            "residue",
            trace.iter().map(|r| r.residue).sum::<usize>(),
            expected.support_residue,
        ),
    ] {
        if actual != expected {
            differences.push(serde_json::json!({"kind":kind,"actual":actual,"expected":expected}));
        }
    }
    differences
}

/// Ruling r5b-1: pin the R2/R3 evidence-only call update without normalisation.
#[test]
fn strict_r2_and_r3_call_flags_match_frozen_lab() {
    let mut mismatches = Vec::new();
    for r3 in [false, true] {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1200);
        f.put(0x1005, &[0xc3]);
        if r3 {
            f.branch(0x1200, 0xe9, 0x1400);
            f.put(0x1400, &[0xc3]);
        } else {
            f.put(0x1200, &[0xc3]);
            f.push(0x1600, 0x3000);
            f.word(0x3010, u32::MAX - 1);
            f.ptr(0x3018, 0x1200);
        }
        let image = f.image(true);
        let (actual, trace) = validation::capture(|| f.run_s2(&[0x1000]));
        let expected = lab(&image, &[0x1000], None, 0);
        assert_eq!(decisions(&actual), lab_decisions(&expected));
        let differences = round_observable_differences(&trace, &expected);
        eprintln!(
            "strict baseline case={} differences={differences:?}",
            if r3 { "R3" } else { "R2" }
        );
        mismatches.extend(differences);
    }
    assert!(
        mismatches.is_empty(),
        "strict baseline R2/R3 differences: {mismatches:?}"
    );
}

/// Ruling 1: repeated free decodes still consume the independent visit budget.
#[test]
fn slide_work_cut_is_local_and_preserves_the_settled_start() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1200);
    f.branch(0x1105, 0xe8, 0x1201);
    f.put(0x110a, &[0xc3]);
    f.put(0x1200, &[0x90; 200]);
    f.put(0x12c8, &[0xc3]);
    let image = f.image(true);
    let checkpoint = Checkpoint::never();
    let work = Rc::new(Work {
        instruction_limit: 80,
        ..Work::new()
    });
    let (out, trace) = validation::capture(|| {
        discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &checkpoint,
            false,
            work.clone(),
            0,
        )
    });
    assert!(work.cut.get());
    assert_eq!(work.instructions.get(), 80);
    // Review L-b: exactly the unsettled starts are cut, by address: the
    // slide whose walk the bound stopped, and its neighbour not yet walked.
    assert_eq!(accepted(&out), BTreeSet::from([0x1100]));
    let cut: BTreeSet<u32> = out
        .candidates
        .iter()
        .filter(|c| c.reason == Reason::NotJudged)
        .map(|c| c.start)
        .collect();
    assert_eq!(cut, BTreeSet::from([0x1200, 0x1201]));
    assert_eq!(out.candidates.len(), 2);
    // The storage: the cut walk holds no more than the bound let it decode,
    // and nothing is indexed for a cut round.
    let last = trace.last().expect("rounds");
    let (bad, was_cut, end) = last.bodies[&0x1200];
    assert!(bad.is_none() && was_cut, "{:?}", last.bodies[&0x1200]);
    assert!(end < 0x1200 + 80, "the cut walk covers {:#x}", end);
    assert!(!last.bodies.contains_key(&0x1201));
    assert_eq!(
        out.usage.relation_entries as u64,
        out.usage.bounds["relation_entries"].used
    );
    // The diagnostic names the bound, its use and the local cut.
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(summary.contains("MAX_X86_DISCOVERY_VISITS=80: used 80"));
    assert!(summary.contains("local cut=true"));
    assert!(
        out.diagnostics
            .by_code("PE0115")
            .iter()
            .any(|d| d.message.contains("independent work bound reached=true"))
    );
}

/// Ruling 2: the controller's recorded nop-slide result is InsideBody(lowest).
/// Geometry-only scale checks avoid materialising the lab's quadratic graph.
#[test]
fn nop_slide_1500_and_20000_owners_has_linear_stored_geometry() {
    for n in [1500u32, 20000] {
        let checkpoint = Checkpoint::never();
        let work = Rc::new(Work::new());
        let mut nodes = BTreeMap::new();
        let mut bodies = BTreeMap::new();
        for i in 0..n {
            let at = 0x1000 + i;
            nodes.insert(
                at,
                Node {
                    accepted: true,
                    call: true,
                    ..Node::default()
                },
            );
            bodies.insert(
                at,
                Body {
                    owners: vec![Run {
                        lo: at,
                        hi: 0x1000 + n,
                        tail: false,
                        weak: false,
                    }],
                    ..Body::default()
                },
            );
        }
        let graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
        assert!(graph.entries() <= n as usize);
        let result = relations::select(
            &nodes.keys().copied().collect(),
            &graph,
            &BTreeSet::new(),
            &checkpoint,
        );
        assert!(result.pending.is_empty());
        assert_eq!(result.demoted.len(), n as usize - 1);
        assert!(result.demoted.values().all(|&owner| owner == 0x1000));
        assert!(!work.cut.get());
        assert!(work.relations.get() < u64::from(n) * 12);
    }
}
#[test]
fn nop_slide_1500_calls_byte_fixture_equals_the_frozen_engine() {
    let mut f = Fixture::new();
    // 1500 proposing sites to the same 100-entry slide, all below .rdata.
    f.code.resize(0x2000, 0xcc);
    for n in 0..1500 {
        f.branch(0x1000 + 5 * n, 0xe8, 0x2e00 + n % 100);
    }
    f.put(0x1000 + 7500, &[0xc3]);
    f.put(0x2e00, &[0x90; 100]);
    f.put(0x2e64, &[0xc3]);
    compare_lab(&f, &[0x1000], None, 0);
}

/// L2: overlapping spans do not order their high endpoints. Lookup is by
/// the independently sorted instruction-start vector, including weak starts.
#[test]
fn body_entry_finds_weak_start_inside_overlapping_runs() {
    let body = Body {
        code: Instructions {
            starts: vec![0x1000, 0x1002, 0x1003],
            flags: vec![0x1f, 0x21, 0x11],
        },
        ..Body::default()
    };
    assert!(body.entry(0x1002, 0x20, &Checkpoint::never()));
    assert!(!body.entry(0x1001, 0x20, &Checkpoint::never()));
}
#[test]
fn scope_allowance_cut_keeps_rounds_running_as_in_lab() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x3000);
    f.branch(0x1005, 0xe8, 0x1700);
    f.branch(0x100a, 0xe8, 0x1200);
    f.put(0x100f, &[0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.put(0x1200, &[0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    f.put(0x1400, &[0xc3]);
    let out = compare_lab(&f, &[0x1000], None, MAX_SCOPE_RECORDS_PER_IMAGE);
    assert!(accepted(&out).contains(&0x1200));
    assert!(out.usage.bounds["scope_records"].bound);
}
#[test]
fn anchored_mov_and_auxiliary_decodes_share_the_exact_lab_byte_cut() {
    let mut f = Fixture::cxx();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    for bytes in [15, 32, 64, 96, 128, 256, 512] {
        compare_lab(&f, &[0x1000], Some(bytes), 0);
    }
}
#[test]
fn independent_mutual_pairs_have_the_lab_scc_cut_point() {
    for pairs in [10, 25] {
        let mut f = Fixture::new();
        for n in 0..pairs {
            let at = 0x1400 + 16 * n;
            f.branch(0x1000 + 10 * n, 0xe8, at);
            f.branch(0x1005 + 10 * n, 0xe8, at + 8);
            f.put(at, &[0x75, 6, 0xc3]);
            f.put(at + 8, &[0x75, 0xf6, 0xc3]);
        }
        f.put(0x1000 + 10 * pairs, &[0xc3]);
        let out = compare_lab(&f, &[0x1000], None, 0);
        if pairs == 25 {
            assert!(out.usage.bounds["scc_work"].bound);
        }
    }
}
#[test]
fn convergence_requires_a_round_without_new_walks() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert_eq!(out.usage.bounds["promotion_rounds"].used, 3);
    assert!(
        out.diagnostics.by_code("PE0370")[0]
            .message
            .contains("witness=true")
    );
}
#[test]
fn cxx_funclet_with_an_independent_direct_call_is_not_refused() {
    let mut f = Fixture::cxx();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert!(accepted(&out).contains(&0x1400));
}
#[test]
fn scope_and_demotion_diagnostics_are_asserted_with_anchor_and_table() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x3000);
    f.branch(0x1005, 0xe8, 0x1700);
    f.put(0x100a, &[0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    f.put(0x1400, &[0xc3]);
    let good = f.run(&[0x1000]);
    assert!(!good.diagnostics.by_code("PE0371").is_empty());
    f.word(0x3010, 0);
    let bad = f.run(&[0x1000]);
    let message = &bad.diagnostics.by_code("PE0372")[0].message;
    assert!(message.contains("0x3000") && message.contains("anchor"));
    assert!(
        message.contains("4096"),
        "anchor instruction RVA is present: {message}"
    );
    // C1d2: a parser's refusal far below every bound: its text is the one
    // before C1d, whole.
    assert_eq!(MAX_SCOPE_RECORDS_PER_IMAGE, 4_194_304);
    assert_eq!(
        message,
        "1 anchor table(s) failed record 0/header; 1 records charged, MAX_SCOPE_RECORDS_PER_IMAGE=4194304; first failures [\"table 0x3000, anchors Some({4096}): enclosing level is not an earlier record or -2\"]"
    );
    let mut d = Fixture::new();
    d.branch(0x1000, 0xe8, 0x1200);
    d.branch(0x1005, 0xe8, 0x1240);
    d.put(0x100a, &[0xc3]);
    d.put(0x1200, &[0x75, 0x3e, 0xc3]);
    d.put(0x1240, &[0xc3]);
    assert!(!d.run(&[0x1000]).diagnostics.by_code("PE0374").is_empty());
}

/// C1d2 (the controller's ruling on PE0372): a refused table anchored by
/// six pushes names all six, below every bound, not the first four.
#[test]
fn a_refused_scope_table_names_every_anchor_below_the_bounds() {
    let mut f = Fixture::new();
    for n in 0..6 {
        f.push(0x1000 + 5 * n, 0x3000);
    }
    f.branch(0x101e, 0xe8, 0x1700);
    f.put(0x1023, &[0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.word(0x3010, 0);
    f.ptr(0x3018, 0x1400);
    f.put(0x1400, &[0xc3]);
    let out = f.run(&[0x1000]);
    let message = &out.diagnostics.by_code("PE0372")[0].message;
    assert!(
        message.contains(
            "[\"table 0x3000, anchors Some({4096, 4101, 4106, 4111, 4116, 4121}): enclosing level is not an earlier record or -2\"]"
        ),
        "every anchor is named: {message}"
    );
    assert!(!message.contains("rows"), "{message}");
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(!summary.contains("local cut=true"), "{summary}");
}

/// C1d2 (opus P3-1): the shape `x86_counted_bytes.rs`'s node-and-selection
/// input relies on. Pairs of functions one byte apart whose bodies hold
/// each other's start are containment cycles of two; with five of them the
/// sparse components cache decides the selection, with six it leaves it to
/// the full pass over every live node, whatever the leaves beside them.
#[test]
fn six_containment_cycles_leave_the_selection_to_the_full_pass() {
    let fallbacks = |cycles: u32| {
        let mut f = Fixture::new();
        let mut at = 0x1000;
        for n in 0..20 {
            let leaf = 0x1400 + 16 * n;
            f.branch(at, 0xe8, leaf);
            f.put(leaf, &[0x31, 0xc0, 0xc3]);
            at += 5;
        }
        for n in 0..cycles {
            let pair = 0x1800 + 16 * n;
            f.put(pair, &[0x90, 0x90, 0x74, 0xfc, 0xc3]);
            f.branch(at, 0xe8, pair);
            f.branch(at + 5, 0xe8, pair + 1);
            at += 10;
        }
        f.put(at, &[0xc3]);
        let before = components::FALLBACKS.with(Cell::get);
        let out = f.run(&[0x1000]);
        let after = components::FALLBACKS.with(Cell::get);
        for n in 0..cycles {
            let pair = 0x1800 + 16 * n;
            assert!(
                accepted(&out).contains(&pair) != accepted(&out).contains(&(pair + 1)),
                "one of the pair at {pair:#x} is selected"
            );
        }
        after - before
    };
    assert_eq!(fallbacks(5), 0, "five cycles are the sparse cache's");
    assert!(fallbacks(6) > 0, "six cycles are the full pass's");
}

/// C1d2: only when the retained-bytes ceiling refuses PE0372's text is a
/// table's line bounded to its first four anchors, and the line says so.
/// The ceiling here is the run's own peak before its diagnostics: every
/// decision is the unbounded run's.
#[test]
fn a_pe0372_text_the_ceiling_refuses_is_bounded_and_says_so() {
    const PUSHES: u32 = 600;
    let mut f = Fixture::new();
    for n in 0..PUSHES {
        f.push(0x1000 + 5 * n, 0x3000);
    }
    f.put(0x1000 + 5 * PUSHES, &[0xc3]);
    f.word(0x3010, 0);
    let image = f.image(true);
    let run = |work: &Rc<Work>| {
        discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        )
    };
    let clean = run(&Rc::new(Work::new()));
    let full = &clean.diagnostics.by_code("PE0372")[0].message;
    // The last of the 600 anchors, 0x1000 + 5 * 599, is named.
    assert!(
        full.contains("Some({4096, 4101,") && full.contains(", 7091}):"),
        "{full}"
    );
    // C1e2: PE0370's retained-bytes field and the public bound agree, and
    // the text's admission is inside the peak they report.
    let retained = |out: &Output| {
        let summary = &out.diagnostics.by_code("PE0370")[0].message;
        let field = summary
            .split("MAX_X86_RETAINED_BYTES=")
            .nth(1)
            .and_then(|rest| rest.split("; at the peak").next())
            .expect("PE0370 names the retained bytes")
            .to_owned();
        let peak: u64 = field
            .split(": peak ")
            .nth(1)
            .and_then(|rest| rest.split(',').next())
            .and_then(|peak| peak.parse().ok())
            .expect("PE0370 names the peak");
        let bound = &out.usage.bounds["retained_bytes"];
        assert_eq!(bound.used, peak, "{summary}");
        (field, peak, bound.bound)
    };
    let (field, peak, bound) = retained(&clean);
    assert!(field.ends_with("cut=false") && !bound, "{field}");
    assert!(clean.diagnostics.by_code("PE0115").is_empty());
    // The text's admission is inside the reported peak: at that ceiling the
    // whole text is admitted and nothing is cut.
    let at_peak = run(&Rc::new(Work {
        held_limit: peak,
        ..Work::new()
    }));
    assert_eq!(&at_peak.diagnostics.by_code("PE0372")[0].message, full);
    let (field, _, bound) = retained(&at_peak);
    assert!(field.ends_with("cut=false") && !bound, "{field}");
    assert!(at_peak.diagnostics.by_code("PE0115").is_empty());
    // The text is the last thing admitted, and the run's peak: one byte
    // less refuses it.
    let limit = peak - 1;
    let work = Rc::new(Work {
        held_limit: limit,
        ..Work::new()
    });
    let out = run(&work);
    assert_eq!(accepted(&out), accepted(&clean));
    let message = &out.diagnostics.by_code("PE0372")[0].message;
    assert!(
        message.contains(&format!(
            "table 0x3000, anchors Some({{4096, 4101, 4106, 4111}}) of {PUSHES} rows (the rest not named: MAX_X86_RETAINED_BYTES refused the text): "
        )),
        "{message}"
    );
    // The refusal is a cut wherever the retained bytes are reported: the
    // public bound, PE0370's field and its local cut, and PE0115. The
    // refused text never counted, so the final peak is below the clean one.
    let (field, refused_peak, bound) = retained(&out);
    assert!(bound, "the public retained-bytes bound is cut");
    assert_eq!(
        field,
        format!("{limit}: peak {refused_peak}, cut=true"),
        "PE0370's retained-bytes field"
    );
    assert!(refused_peak < limit, "{refused_peak} < {limit}");
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(summary.contains("; local cut=true;"), "{summary}");
    assert!(summary.contains(", local work=true; "), "{summary}");
    let ceiling = &out.diagnostics.by_code("PE0115");
    assert_eq!(ceiling.len(), 1, "PE0115 names the cut");
    assert!(
        ceiling[0]
            .message
            .contains("independent work bound reached=true"),
        "{}",
        ceiling[0].message
    );
}

/// Lab r6_eh4_weak_anchor_keeps_funclet_strong, in the selected S2-eh shape.
#[test]
fn weak_eh4_anchor_still_walks_its_funclet_strong() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1200, 0xe8, 0x1500);
    f.push(0x1205, 0x3000);
    f.branch(0x120a, 0xe8, 0x1700);
    f.put(0x120f, &[0xc3]);
    f.put(0x1500, &[0xeb, 0xfe]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    f.put(0x1400, &[0x75, 1, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert!(matches!(
        reason(&out, 0x1200),
        Some(Reason::BodyInconsistent { .. })
    ));
}
/// X86-FINALLY: an EH4 key the scan kept, met on the C++ registration
/// route, answers with its EH4 records, as the laboratory's one scope cache
/// does. That is ucrtbase's route since the revision (a scope table in
/// `.text` pushed before straight-line FS:[0] code), and its records are SEH
/// funclets. Until the revision the library kept the two keys apart here and
/// reached 0x1600 through the thunk's FuncInfo, which no laboratory did; the
/// collision is still counted.
#[test]
fn a_kept_eh4_key_answers_the_cxx_route_as_the_laboratory_does() {
    let image = shared_text_page(true);
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
    );
    let mut variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    variant.cxx_scope_start = 0;
    let decision = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(out.usage.l1_collisions, 1);
    assert!(!accepted(&out).contains(&0x1600));
    assert_eq!(decisions(&out), lab_decisions(&decision));
    assert!(
        !lab(&image, &[0x1000], None, 0)
            .accepted
            .contains_key(&0x1600),
        "the frozen mixed cache returned EH4 records as C++ targets"
    );
}
/// Review L-a: the lab consults its one scope cache before it detects a
/// registration thunk, so an EH4 key met on the C++ route is a collision
/// even when no thunk follows.
#[test]
fn a_cache_collision_is_counted_where_the_lab_consults_its_cache() {
    let image = shared_text_page(false);
    assert!(
        crate::pe_cxx_eh::x86_eh_thunk(&image.as_memory(), image.base(), 0x2000).is_none(),
        "no registration thunk at the shared key"
    );
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
    );
    assert_eq!(out.usage.l1_collisions, 1);
}
/// A text page shared with `.rdata`: an EH4 table at 0x2000 that a push in
/// a registration prologue also names, with a C++ registration thunk there
/// when `thunk`.
fn shared_text_page(thunk: bool) -> PeImage {
    let mut f = Fixture::cxx();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.push(0x1100, 0x2000);
    f.push(0x1800, 0x2000);
    f.put(0x1805, &[0xc3]);
    f.branch(0x1500, 0xe8, 0x1600);
    f.put(0x1505, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    let mut shared = vec![0u8; 0x2000];
    shared[0x1000..].copy_from_slice(&f.data);
    shared[0] = 0xb8;
    shared[1..5].copy_from_slice(&(0x1000_0000u32 + 0x3000).to_le_bytes());
    shared[5] = 0xe9;
    shared[6..10].copy_from_slice(&(0x1700u32.wrapping_sub(0x200a)).to_le_bytes());
    if !thunk {
        shared[..10].fill(0xc3);
    }
    shared[0x10..0x14].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    shared[0x18..0x1c].copy_from_slice(&(0x1000_0000u32 + 0x1400).to_le_bytes());
    f.reloc.extend([0x2001, 0x2018]);
    let mut rel = Vec::new();
    let mut pages: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
    for at in f.reloc {
        pages
            .entry(at & !0xfff)
            .or_default()
            .push(0x3000 | (at & 0xfff) as u16);
    }
    for (page, mut entries) in pages {
        if entries.len() % 2 != 0 {
            entries.push(0);
        }
        rel.extend(page.to_le_bytes());
        rel.extend((8 + 2 * entries.len() as u32).to_le_bytes());
        for entry in entries {
            rel.extend(entry.to_le_bytes());
        }
    }
    let mut image = test_image::build(
        false,
        &[
            (".text", 0x1000, test_image::CODE, f.code),
            (".rdata", 0x2000, test_image::RDATA, shared),
            (".reloc", 0x4000, test_image::RDATA, rel.clone()),
        ],
        &[(5, 0x4000, rel.len() as u32)],
        0x1000,
    );
    // The production loader rejects shared-page section geometry. Force only
    // its code-page predicate to test the controller's cache-collision case;
    // this does not claim a publicly loadable image has overlapping rights.
    image.mark_code_page_for_test(0x2000);
    image
}
/// Review P6: EH4 records are read from a section that is neither
/// executable nor writable, readable or not, exactly as the frozen discovery
/// reads them: the decisions and the shared scope accounting equal the lab's.
#[test]
fn eh4_reads_a_metadata_section_without_the_read_flag_as_the_lab_does() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    f.push(0x1200, 0x3000);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    // Initialized data without IMAGE_SCN_MEM_READ.
    let image = PeImage::load(&f.file_with(true, 0x40)).unwrap();
    assert!(
        image
            .sections()
            .iter()
            .any(|s| s.rva == 0x3000 && s.characteristics & 0x4000_0000 == 0)
    );
    let read = seh::eh4(&image, &f.reloc, 0x3000, &mut 0, &Checkpoint::never());
    assert!(!read.refused && read.records == 1, "{:?}", read.failure);
    assert_eq!(read.targets, [0x1400]);
    let out = compare_lab_image(&image, &[0x1000], None, 0);
    assert_eq!(
        reason(&out, 0x1400),
        Some(Reason::ScopeFunclet { owner: 0x3000 })
    );
    assert!(out.usage.scope_visits > 0);
}
#[test]
fn overlapping_table_starts_share_slot_cache_reads() {
    let mut f = table_fixture();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1300);
    f.put(0x100a, &[0xc3]);
    for (at, table) in [(0x1200, 0x3000), (0x1300, 0x3004)] {
        f.put(at, &[0xff, 0x24, 0x85]);
        f.ptr(at + 3, table);
    }
    f.ptr(0x3004, 0x1250);
    f.put(0x1250, &[0xc3]);
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert!(!out.usage.bounds["relation_visits"].bound);
    assert_eq!(
        out.usage.table_slot_reads, 3,
        "two shared entries and their one shared terminator are read once over all starts/rounds"
    );
}

/// Review H1: many distinct indirect jumps through one long table hold one
/// fixed-size cache entry each; the table's targets are held once, in the
/// slot cache, and every later visit replays them from it.
#[test]
fn many_jumps_through_one_table_retain_no_per_jump_targets() {
    const JUMPS: u32 = 64;
    const ENTRIES: u32 = 1023;
    let mut f = Fixture::new();
    f.data.resize(0x2000, 0);
    for k in 0..JUMPS {
        let at = 0x1800 + 8 * k;
        f.put(at, &[0xff, 0x24, 0x85]);
        f.ptr(at + 3, 0x4000);
        // The calls make every jump a walked start of its own (a replay in
        // round 2); the branches read each table first in round 1.
        f.branch(0x1000 + 5 * k, 0xe8, at);
        f.put(0x1600 + 6 * k, &[0x0f, 0x84]);
        f.put(
            0x1602 + 6 * k,
            &at.wrapping_sub(0x1606 + 6 * k).to_le_bytes(),
        );
    }
    f.put(0x1000 + 5 * JUMPS, &[0xc3]);
    f.put(0x1600 + 6 * JUMPS, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    for n in 0..ENTRIES {
        f.ptr(0x4000 + 4 * n, 0x1400);
    }
    let ((), trace) = validation::capture(|| {
        compare_lab(&f, &[0x1000, 0x1600], None, 0);
    });
    let last = trace.last().expect("rounds");
    assert_eq!(last.jumps, JUMPS as usize);
    assert!(
        last.slots > ENTRIES as usize,
        "every slot and the terminator"
    );
    let per_jump_copies = (JUMPS * ENTRIES * 4) as usize;
    let bound = JUMPS as usize * 64 + WALK_PENDING_RETAINED * 8;
    assert!(
        last.dispatch_bytes <= bound && bound < per_jump_copies / 4,
        "dispatch cache holds {} bytes; per-jump target copies would be {per_jump_copies}",
        last.dispatch_bytes
    );
}

/// Review H1 (r6b): a jump-cache entry is 12 bytes and owns no heap, so the
/// cache's retained bytes are its table alone. The const assertions beside
/// `Jump` refuse a heap field when it is compiled; this refuses it when run.
#[test]
fn a_jump_entry_is_fixed_size_and_owns_no_heap() {
    assert_eq!(std::mem::size_of::<Jump>(), 12);
    assert!(!std::mem::needs_drop::<Jump>());
    assert!(!std::mem::needs_drop::<(u32, Option<Jump>)>());
}

/// A PE32 image of `code` at 0x1000 with one relocation site in data, so
/// that discovery may promote.
fn code_image(code: Vec<u8>) -> PeImage {
    let data_rva = (0x1000 + code.len() as u32).next_multiple_of(0x1000);
    let reloc_rva = data_rva + 0x1000;
    let mut rel = Vec::new();
    rel.extend(data_rva.to_le_bytes());
    rel.extend(12u32.to_le_bytes());
    rel.extend([0, 0x30, 0, 0]);
    test_image::build(
        false,
        &[
            (".text", 0x1000, test_image::CODE, code),
            (".rdata", data_rva, test_image::RDATA, vec![0; 4]),
            (".reloc", reloc_rva, test_image::RDATA, rel.clone()),
        ],
        &[(5, reloc_rva, rel.len() as u32)],
        0x1000,
    )
}

/// Review finding 2: one walk that pushes more entries than the retained
/// stack holds keeps at most `WALK_PENDING_RETAINED` of them afterwards.
#[test]
fn a_walk_past_the_retained_stack_releases_the_excess() {
    const BRANCHES: usize = 5000;
    let mut code = Vec::new();
    for _ in 0..BRANCHES {
        // jz to the next instruction: one stack entry each, popped only
        // after the straight path ends.
        code.extend([0x74, 0x00]);
    }
    code.push(0xc3);
    let image = code_image(code);
    let (out, trace) = validation::capture(|| {
        discover(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
        )
    });
    assert_eq!(
        decisions(&out),
        lab_decisions(&lab(&image, &[0x1000], None, 0))
    );
    let (retained, peak) = trace.last().expect("rounds").walk_pending;
    assert!(peak >= BRANCHES, "the walk pushed {peak} entries");
    assert!(
        retained <= WALK_PENDING_RETAINED,
        "the stack retains {retained} entries"
    );
}

#[test]
fn independent_relation_cut_preserves_an_earlier_complete_decision() {
    let cut_checks = validation::s3::cut_checks();
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1200);
    f.put(0x1105, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let mut found = false;
    for limit in 1..200 {
        let work = Rc::new(Work {
            relation_limit: limit,
            ..Work::new()
        });
        let out = discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        );
        if work.cut.get() && accepted(&out).contains(&0x1100) {
            assert!(out.candidates.iter().any(|c| c.reason == Reason::NotJudged));
            assert_eq!(work.relations.get(), limit);
            // Ruling r6-1: the library-only bound is local and named.
            assert!(work.relation_cut.get() && !work.instruction_cut.get());
            assert!(out.usage.bounds["relation_visits"].bound);
            let summary = &out.diagnostics.by_code("PE0370")[0].message;
            assert!(summary.contains(&format!("MAX_X86_RELATION_VISITS={limit}: used {limit}")));
            assert!(summary.contains("local cut=true"));
            found = true;
            break;
        }
    }
    assert!(
        found,
        "a local relation cut must not wipe a completed prior judgement"
    );
    assert!(validation::s3::cut_checks() > cut_checks);
}
#[test]
fn shared_64_scope_records_and_1024_table_entries_match_lab() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x3000);
    f.branch(0x1005, 0xe8, 0x1700);
    f.branch(0x100a, 0xe8, 0x1400);
    f.put(0x100f, &[0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.put(0x1400, &[0xc3]);
    for n in 0..64 {
        f.word(0x3010 + 12 * n, 0xffff_fffe);
        f.ptr(0x3018 + 12 * n, 0x1400);
    }
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert!(out.usage.bounds["eh4_records_per_table"].bound);
    let mut f = Fixture::new();
    f.data.resize(0x2000, 0);
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x3000);
    f.put(0x1400, &[0xc3]);
    for n in 0..1025 {
        f.ptr(0x3000 + 4 * n, 0x1400);
    }
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert!(out.usage.bounds["jump_entries_per_table"].bound);
    assert_eq!(out.usage.jump_table_cuts, 1);
    assert_eq!(out.usage.jump_table_cut_starts, [0x3000]);
}
#[test]
fn shared_round_64_cut_has_the_same_candidates_as_lab() {
    let mut f = Fixture::new();
    for n in 0..70 {
        let at = 0x1000 + 8 * n;
        f.branch(at, 0xe8, at + 8);
        f.put(at + 5, &[0xc3]);
    }
    f.put(0x1000 + 8 * 70, &[0xc3]);
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert!(out.usage.bounds["promotion_rounds"].bound);
}
#[test]
fn strict_funcinfo_scope_exhaustion_has_the_same_cut_point_as_lab() {
    let f = Fixture::cxx();
    let out = compare_lab(&f, &[0x1000], None, MAX_SCOPE_RECORDS_PER_IMAGE - 1);
    assert!(out.usage.bounds["scope_records"].bound);
}
#[test]
fn auxiliary_charge_stages_are_observed_not_redecoded_by_the_runner() {
    let mut f = Fixture::cxx();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    let out = compare_lab(&f, &[0x1000], None, 0);
    for stage in ["scan", "R3", "R4", "touches_fs", "anchored_mov"] {
        assert!(
            out.usage.auxiliary_visits.get(stage).copied().unwrap_or(0) > 0,
            "missing {stage}"
        );
    }
    assert!(out.usage.auxiliary_bytes["anchored_mov"] >= 5);
    let mut f = Fixture::new();
    f.push(0x1000, 0x3000);
    f.branch(0x1005, 0xe8, 0x1700);
    f.put(0x100a, &[0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    let out = compare_lab(&f, &[0x1000], None, 0);
    // X86-NOCF-D2 rule (c): the scan's FS:[0] probe from the `push` decodes
    // the call first (charged to `touches_fs`), so the anchored route's
    // read of it is a visit with no new charge, as in the laboratory.
    assert!(out.usage.auxiliary_visits["following"] >= 1);
    assert_eq!(out.usage.auxiliary_bytes["following"], 0);
    assert!(out.usage.auxiliary_bytes["touches_fs"] >= 10);
}
#[test]
fn shared_per_walk_byte_ceiling_has_the_lab_cut_point() {
    let len = MAX_FUNCTION_DECODE_BYTES as usize + 64;
    let mut code = vec![0x90; len];
    let target = 0x1000 + len as u32 - 1;
    code[0] = 0xe8;
    code[1..5].copy_from_slice(&(target - 0x1005).to_le_bytes());
    code[len - 1] = 0xc3;
    let data_rva = (0x1000 + len as u32).next_multiple_of(0x1000);
    let reloc_rva = data_rva + 0x1000;
    let mut rel = Vec::new();
    rel.extend(data_rva.to_le_bytes());
    rel.extend(12u32.to_le_bytes());
    rel.extend([0, 0x30, 0, 0]);
    let image = test_image::build(
        false,
        &[
            (".text", 0x1000, test_image::CODE, code),
            (".rdata", data_rva, test_image::RDATA, vec![0; 4]),
            (".reloc", reloc_rva, test_image::RDATA, rel.clone()),
        ],
        &[(5, reloc_rva, rel.len() as u32)],
        0x1000,
    );
    let mut budget = Budget::for_image(&image);
    let out = discover(
        &image,
        &BTreeSet::from([0x1000]),
        &mut budget,
        &Checkpoint::never(),
    );
    let expected = lab(&image, &[0x1000], None, 0);
    assert_eq!(decisions(&out), lab_decisions(&expected));
    assert_eq!(budget.decoded, expected.decoded);
    assert!(out.usage.bounds["walk_bytes"].bound);
}
#[test]
fn malformed_iat_read_is_named_instead_of_silently_disabling_r4() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x25]);
    f.ptr(0x1202, 0x3da0);
    f.word(0x3d00, 0xffff_f000);
    f.word(0x3d0c, 0xffff_e000);
    f.word(0x3d10, 0x3da0);
    let out = f.run_source_refused(&[0x1000]);
    assert!(
        out.diagnostics
            .entries
            .iter()
            .any(|d| d.message.contains("loader_written failed") && d.message.contains("R4"))
    );
}

/// Full byte-level calls: the same 1500 distinct slide entries, reached from
/// either 1500 or20000 sites. The separate geometry case scales to20000
/// distinct owners without constructing the lab's quadratic pair matrix.
#[test]
fn nop_slide_1500_and_20000_call_sites_equal_lab_without_a_cut() {
    for calls in [1500u32, 20000] {
        let sled = 0x20000u32;
        let mut code = vec![0xcc; 0x22000];
        for n in 0..calls {
            let at = 0x1000 + 5 * n;
            let index = (at - 0x1000) as usize;
            code[index] = 0xe8;
            code[index + 1..index + 5].copy_from_slice(&(sled + n % 1500 - at - 5).to_le_bytes());
        }
        code[(5 * calls) as usize] = 0xc3;
        code[(sled - 0x1000) as usize..(sled - 0x1000 + 1500) as usize].fill(0x90);
        code[(sled - 0x1000 + 1500) as usize] = 0xc3;
        let rel = [0, 0, 3, 0, 12, 0, 0, 0, 0, 0x30, 0, 0];
        let image = test_image::build(
            false,
            &[
                (".text", 0x1000, test_image::CODE, code),
                (".rdata", 0x30000, test_image::RDATA, vec![0; 4]),
                (".reloc", 0x31000, test_image::RDATA, rel.to_vec()),
            ],
            &[(5, 0x31000, 12)],
            0x1000,
        );
        let roots = BTreeSet::from([0x1000]);
        let out = discover_fixed(&image, &roots, &mut Budget::for_image(&image));
        let frozen = lab(&image, &[0x1000], None, 0);
        assert_eq!(decisions(&out), lab_decisions(&frozen));
        assert_eq!(accepted(&out), BTreeSet::from([sled]));
        assert!(
            out.candidates
                .iter()
                .all(|c| c.reason == Reason::InsideBody { owner: sled })
        );
        assert!(
            !out.usage.bounds["instruction_visits"].bound
                && !out.usage.bounds["relation_visits"].bound
        );
        // Review H1 (r6b2): the shape is quadratic (1500 starts falling
        // through one 1500-byte sled). With production limits, which follow
        // the 1.6 MB budget, its stored chain rows (one per strong sled
        // instruction of each owner) cross the relation entry bound (17/64
        // of the budget): a local, named cut that
        // contradicts no decision of the lab's.
        let production = discover(
            &image,
            &roots,
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
        );
        let entries = &production.usage.bounds["relation_entries"];
        assert!(entries.bound && !production.usage.bounds["instruction_visits"].bound);
        assert_eq!(
            entries.limit,
            crate::limits::x86_relative_limit(
                crate::limits::MAX_X86_RELATION_ENTRIES,
                crate::limits::X86_RELATION_ENTRIES_PER_64_BUDGET_BYTES,
                Budget::for_image(&image).byte_limit,
            )
        );
        let summary = &production.diagnostics.by_code("PE0370")[0].message;
        assert!(
            summary.contains(&format!(
                "MAX_X86_RELATION_ENTRIES={}: peak {}, cut=true",
                entries.limit, entries.used
            )),
            "{summary}"
        );
        assert!(accepted(&production).is_subset(&accepted(&out)));
        assert!(
            production
                .candidates
                .iter()
                .all(|c| c.reason == Reason::NotJudged)
        );
    }
}

/// Part 3 (r6b): discovery applies the three calibrated library-only limits
/// and names each in PE0370. The fixtures above cross each one at an
/// injected value: `slide_work_cut_is_local_and_preserves_the_settled_start`
/// (instruction visits),
/// `independent_relation_cut_preserves_an_earlier_complete_decision`
/// (relation visits) and
/// `relation_storage_cut_is_local_in_entry_units` (relation entries).
#[test]
fn the_calibrated_library_limits_are_applied_and_named() {
    let work = Work::new();
    assert_eq!(
        (
            work.instruction_limit,
            work.relation_limit,
            work.entry_limit
        ),
        (
            crate::limits::MAX_X86_DISCOVERY_VISITS,
            crate::limits::MAX_X86_RELATION_VISITS,
            crate::limits::MAX_X86_RELATION_ENTRIES
        )
    );
    // Review H1 (r6b2): at the 256 MiB budget cap the relative limits are
    // the constants, so chrome.dll's are unchanged.
    let cap = Work::for_budget(crate::limits::MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE);
    assert_eq!(
        (cap.instruction_limit, cap.relation_limit, cap.entry_limit),
        (
            work.instruction_limit,
            work.relation_limit,
            work.entry_limit
        )
    );
    // Below it they are ceil(k * byte_limit), k in 64ths: exactly, at a
    // budget that is not a multiple of 64.
    let small = Work::for_budget((1 << 20) + 1);
    assert_eq!(
        (
            small.instruction_limit,
            small.relation_limit,
            small.entry_limit
        ),
        (3_112_963, 18_513_938, 311_297)
    );
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let out = f.run(&[0x1000]);
    let byte_limit = Budget::for_image(&f.image(true)).byte_limit;
    let backed = Backed::of(&f.image(true)).bytes;
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    for (name, limit) in [
        (
            "MAX_X86_DISCOVERY_VISITS",
            crate::limits::x86_work_limit(
                crate::limits::MAX_X86_DISCOVERY_VISITS,
                crate::limits::X86_DISCOVERY_VISITS_PER_64_BUDGET_BYTES,
                crate::limits::X86_DISCOVERY_VISITS_PER_64_HELD_BYTES,
                byte_limit,
                backed,
            ),
        ),
        (
            "MAX_X86_RELATION_VISITS",
            crate::limits::x86_work_limit(
                crate::limits::MAX_X86_RELATION_VISITS,
                crate::limits::X86_RELATION_VISITS_PER_64_BUDGET_BYTES,
                crate::limits::X86_RELATION_VISITS_PER_64_HELD_BYTES,
                byte_limit,
                backed,
            ),
        ),
        (
            "MAX_X86_RELATION_ENTRIES",
            crate::limits::x86_work_limit(
                crate::limits::MAX_X86_RELATION_ENTRIES,
                crate::limits::X86_RELATION_ENTRIES_PER_64_BUDGET_BYTES,
                crate::limits::X86_RELATION_ENTRIES_PER_64_HELD_BYTES,
                byte_limit,
                backed,
            ),
        ),
    ] {
        // The largest budget share is relation visits', 1130/64 < 18
        // (task X86-DUMP-BOUNDS; every share was under 2 before).
        assert!(limit < 18 * byte_limit, "{name} follows the image: {limit}");
        assert!(summary.contains(&format!("{name}={limit}:")), "{summary}");
        assert_eq!(
            out.usage
                .bounds
                .values()
                .filter(|b| b.limit == limit)
                .count(),
            1
        );
    }
}

#[test]
fn exact_independent_budget_use_is_not_reported_as_a_cut() {
    let work = Work {
        instruction_limit: 1,
        relation_limit: 1,
        ..Work::new()
    };
    assert!(work.instruction());
    assert!(work.relation());
    assert!(!work.cut.get());
    assert!(!work.instruction_cut.get() && !work.relation_cut.get());
    assert!(!work.instruction());
    assert!(work.instruction_cut.get());
    assert!(!work.relation_cut.get());
}
#[test]
fn a_finished_walk_in_an_unfinished_round_is_not_a_settled_decision() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1300);
    f.put(0x100a, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.put(0x1300, &[0x90; 200]);
    f.put(0x13c8, &[0xc3]);
    let image = f.image(true);
    let work = Rc::new(Work {
        instruction_limit: 60,
        ..Work::new()
    });
    let out = discover_with_work(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(work.cut.get());
    assert!(accepted(&out).is_empty());
    assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
    assert_eq!(reason(&out, 0x1300), Some(Reason::NotJudged));
}
#[test]
fn relation_storage_cut_is_local_in_entry_units() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1200);
    f.put(0x1105, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let mut found = false;
    for limit in 1..80 {
        let work = Rc::new(Work {
            entry_limit: limit,
            ..Work::new()
        });
        let out = discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        );
        assert!(work.entries_peak.get() <= limit);
        if work.entry_cut.get() && accepted(&out).contains(&0x1100) {
            assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
            assert!(out.usage.bounds["relation_entries"].bound);
            // The library-only bound is local and named (PE0370).
            assert!(
                work.entry_cut.get() && !work.relation_cut.get() && !work.instruction_cut.get()
            );
            let summary = &out.diagnostics.by_code("PE0370")[0].message;
            assert!(summary.contains(&format!(
                "MAX_X86_RELATION_ENTRIES={limit}: peak {}, cut=true",
                work.entries_peak.get()
            )));
            assert!(summary.contains("local cut=true"));
            found = true;
            break;
        }
    }
    assert!(
        found,
        "storage exhaustion must preserve an earlier complete decision"
    );
}

/// Controller ruling (C1d, Codex P2-4): the relation-entry bound admits an
/// owner's chain rows whole or not at all. Three owners of two one-byte
/// strong instructions each (two chain rows and the span of its range:
/// three entries) under a bound of four entries: the first is linked, the
/// second is refused whole, not linked up to the bound, and the counters
/// PE0370 prints say so: the peak is the first owner's three entries, not
/// four.
#[test]
fn the_relation_entry_bound_refuses_a_whole_owner() {
    let checkpoint = Checkpoint::never();
    let mut nodes = BTreeMap::new();
    let mut bodies = BTreeMap::new();
    for n in 0..3u32 {
        let at = 0x10_0000 + 0x100 * n;
        nodes.insert(
            at,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        );
        let mut body = Body::default();
        body.cover(at, at + 2, false, false);
        for k in 0..2 {
            body.code.starts.push(at + k);
            body.code.flags.push(0x11);
            body.strong.starts.push(at + k);
            body.strong.flags.push(0x11);
        }
        bodies.insert(at, body);
    }
    let whole = Relations::new(&nodes, &bodies, Rc::new(Work::new()), &checkpoint);
    assert_eq!(whole.entries(), 9, "unbounded, every owner's three entries");
    let work = Rc::new(Work {
        entry_limit: 4,
        ..Work::new()
    });
    let graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
    assert!(work.entry_cut.get() && work.cut.get(), "the bound binds");
    assert_eq!(
        graph.entries(),
        3,
        "only the first owner's entries are kept"
    );
    assert_eq!(
        work.entries_peak.get(),
        3,
        "the peak PE0370 prints is a whole owner's, never a row inside the next"
    );
}

/// Controller ruling (C1d): the same, as PE0370 prints it in discovery.
/// Over every bound from 1 to 80 rows, where the relation-entry bound cuts,
/// the summary prints the bound and a peak at an owner's boundary: the rows
/// of the owners linked whole. Somewhere the next owner is refused whole
/// with room left for part of it (peak below the bound), which a per-row
/// admission would have filled to the bound.
#[test]
fn pe0370_prints_owner_granular_relation_entries() {
    let mut f = Fixture::new();
    for (n, at) in [0x1000u32, 0x1005, 0x100a].into_iter().enumerate() {
        f.branch(at, 0xe8, 0x1100 + 0x100 * n as u32);
    }
    f.put(0x100f, &[0xc3]);
    for n in 0..3u32 {
        f.put(0x1100 + 0x100 * n, &[0x90, 0xc3]);
    }
    let image = f.image(true);
    let mut below = false;
    let mut cuts = 0;
    for limit in 1..80 {
        let work = Rc::new(Work {
            entry_limit: limit,
            ..Work::new()
        });
        let out = discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        );
        if !work.entry_cut.get() {
            continue;
        }
        cuts += 1;
        let peak = work.entries_peak.get();
        assert!(peak <= limit);
        below |= peak < limit;
        let summary = &out.diagnostics.by_code("PE0370")[0].message;
        assert!(
            summary.contains(&format!(
                "MAX_X86_RELATION_ENTRIES={limit}: peak {peak}, cut=true"
            )),
            "{summary}"
        );
        assert!(
            summary.contains(&format!(
                "MAX_X86_RELATION_VISITS={}: used {}",
                work.relation_limit,
                work.relations.get()
            )),
            "{summary}"
        );
    }
    assert!(cuts > 0, "the bound binds somewhere in the sweep");
    assert!(
        below,
        "no owner was refused whole with room left for part of its rows"
    );
}

#[test]
fn discovered_import_evidence_does_not_turn_into_an_oracle_seed() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x25]);
    f.ptr(0x1202, 0x3da0);
    for (at, value) in [
        (0x3d00, 0x3d80),
        (0x3d0c, 0x3d50),
        (0x3d10, 0x3da0),
        (0x3d80, 0x8000_0001),
        (0x3da0, 0x8000_0001),
    ] {
        f.word(at, value);
    }
    f.data[0xd50..0xd5d].copy_from_slice(b"kernel32.dll\0");
    f.word(0x3c08, 0xffff_f000);
    let mut file = f.file(true);
    // A separate malformed TLS directory makes loader_written fail, while
    // the independent import reader can still enrich a discovered thunk.
    let slot = 0x58 + 0x60 + 9 * 8;
    file[slot..slot + 4].copy_from_slice(&0x3c00u32.to_le_bytes());
    file[slot + 4..slot + 8].copy_from_slice(&24u32.to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let options = crate::function_map::FunctionMapOptions::new().with_x86_discovery_trace();
    let map = FunctionMap::of_with(&image, None, &options).unwrap();
    let thunk = map
        .functions()
        .iter()
        .find(|f| f.start == 0x1200)
        .expect("R4 failure is diagnostic, not a fabricated IAT judgement");
    assert!(
        thunk
            .evidence
            .iter()
            .any(|e| matches!(e, Evidence::DirectCall { .. }))
    );
    assert!(
        thunk
            .evidence
            .iter()
            .any(|e| matches!(e, Evidence::ImportThunk { .. }))
    );
    let trace = map.x86_discovery_trace().unwrap();
    assert!(!trace.seeds.contains_key(&0x1200));
    assert!(trace.seeds.contains_key(&0x1000));
}

#[test]
fn exact_scope_quota_end_does_not_fabricate_a_global_cut() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x3000);
    f.branch(0x1005, 0xe8, 0x1700);
    f.put(0x100a, &[0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.put(0x1400, &[0xc3]);
    for n in 0..64 {
        f.word(0x3010 + 12 * n, 0xffff_fffe);
        f.ptr(0x3018 + 12 * n, 0x1400);
    }
    let out = compare_lab(&f, &[0x1000], None, MAX_SCOPE_RECORDS_PER_IMAGE - 64);
    assert_eq!(out.usage.scope_visits, MAX_SCOPE_RECORDS_PER_IMAGE);
    assert!(!out.usage.bounds["scope_records"].bound);
    assert!(out.diagnostics.by_code("PE0372").is_empty());
}

#[test]
fn demoted_lower_owner_cannot_name_another_targets_refusal() {
    let mut f = Fixture::new();
    for (site, target) in [
        (0x1000, 0x1100),
        (0x1005, 0x1200),
        (0x100a, 0x1300),
        (0x100f, 0x1400),
    ] {
        f.branch(site, 0xe8, target);
    }
    f.put(0x1014, &[0xc3]);
    f.put(0x1100, &[0x90]);
    f.branch(0x1101, 0xe9, 0x11ff);
    f.put(0x11ff, &[0xb8]);
    f.put(0x1200, &[0x0f, 0x85]);
    f.put(0x1202, &(0x1400u32 - 0x1206).to_le_bytes());
    f.put(0x1206, &[0xc3]);
    f.put(0x1300, &[0x0f, 0x85]);
    f.put(0x1302, &(0x1400u32 - 0x1306).to_le_bytes());
    f.put(0x1306, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert_eq!(
        reason(&out, 0x1400),
        Some(Reason::InsideBody { owner: 0x1300 })
    );
    assert!(!accepted(&out).contains(&0x1200));
}

/// An old instruction span must see a newly walked conflicting instruction;
/// retiring/reactivating an owner must remove/restore every logical edge.
#[test]
fn incremental_relations_add_conflicts_and_retire_stale_intervals() {
    let checkpoint = Checkpoint::never();
    let work = Rc::new(Work::new());
    let mut nodes = BTreeMap::from([
        (
            0x1000,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        ),
        (
            0x1002,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        ),
        (
            0x1200,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        ),
    ]);
    let mut bodies = BTreeMap::from([(
        0x1000,
        Body {
            owners: vec![Run {
                lo: 0x1000,
                hi: 0x1004,
                tail: false,
                weak: false,
            }],
            strong: Instructions {
                starts: vec![0x1000],
                flags: vec![0x14],
            },
            ..Body::default()
        },
    )]);
    let mut graph = Relations::new(&nodes, &bodies, work, &checkpoint);
    assert_eq!(graph.targets(0x1000), vec![0x1002]);
    bodies.insert(
        0x1200,
        Body {
            owners: vec![Run {
                lo: 0x1002,
                hi: 0x1004,
                tail: false,
                weak: false,
            }],
            strong: Instructions {
                starts: vec![0x1002],
                flags: vec![0x12],
            },
            ..Body::default()
        },
    );
    graph.sync(&nodes, &bodies);
    assert_eq!(graph.targets(0x1000), vec![0x1002, 0x1200]);
    assert_eq!(graph.incoming(0x1200), vec![0x1000]);
    assert_eq!(
        graph.cause(0x1000, 0x1200),
        Some(Reason::BodyInconsistent { at: 0x1002 })
    );
    let stored = graph.entries();
    for accepted in [false, true, false, true] {
        nodes.get_mut(&0x1000).unwrap().accepted = accepted;
        graph.sync(&nodes, &bodies);
        let fresh = Relations::new(&nodes, &bodies, Rc::new(Work::new()), &checkpoint);
        for at in [0x1000, 0x1002, 0x1200] {
            assert_eq!(graph.targets(at), fresh.targets(at), "targets {at:x}");
            assert_eq!(graph.incoming(at), fresh.incoming(at), "incoming {at:x}");
        }
        if !accepted {
            assert!(
                graph.incoming(0x1200).is_empty(),
                "stale owner interval survived retirement"
            );
            assert_eq!(graph.cause(0x1000, 0x1200), None);
            assert_eq!(
                graph.incoming(0x1002),
                vec![0x1200],
                "retired ordinary interval must not survive"
            );
            assert_eq!(graph.cause(0x1000, 0x1002), None);
        }
        assert_eq!(graph.entries(), stored, "reactivation must reuse geometry");
    }
}

#[test]
fn incremental_unchanged_walk_geometry_is_not_rebuilt_in_later_rounds() {
    let checkpoint = Checkpoint::never();
    let work = Rc::new(Work::new());
    let nodes = BTreeMap::from([(
        0x1000,
        Node {
            accepted: true,
            table: true,
            ..Node::default()
        },
    )]);
    let bodies = BTreeMap::from([(
        0x1000,
        Body {
            owners: vec![Run {
                lo: 0x1000,
                hi: 0x6000,
                tail: false,
                weak: false,
            }],
            strong: Instructions {
                starts: (0x1000..0x6000).collect(),
                flags: vec![0x11; 0x5000],
            },
            ..Body::default()
        },
    )]);
    let mut graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
    let before = work.relations.get();
    let entries = graph.entries();
    for _ in 0..44 {
        graph.sync(&nodes, &bodies);
    }
    assert_eq!(graph.entries(), entries);
    assert!(
        work.relations.get() - before <= 88,
        "unchanged instruction geometry was rebuilt"
    );
}

/// Ruling r6-2: a work refusal at an address another walk (or R3) memoised
/// in the same round is a local cut, in the walk and in R4, never R6(a).
#[test]
fn work_cut_is_checked_before_the_round_memo() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.branch(0x1005, 0xe8, 0x1200);
    f.put(0x100a, &[0xc3]);
    // 0x1100 is walked first and memoises 0x1210.. on its tail path. Its
    // entry is a nop, so R3 does not make it a jump thunk.
    f.put(0x1100, &[0x90]);
    f.branch(0x1101, 0xe9, 0x1210);
    f.put(0x1200, &[0x90; 0x20]);
    f.put(0x1220, &[0xc3]);
    let complete = compare_lab(&f, &[0x1000], None, 0);
    assert_eq!(
        accepted(&complete),
        BTreeSet::from([0x1100, 0x1200]),
        "both are walked bodies"
    );
    let image = f.image(true);
    let (mut walk_cuts, mut r4_cuts) = (0, 0);
    for limit in 1..160 {
        let work = Rc::new(Work {
            instruction_limit: limit,
            ..Work::new()
        });
        let (_, trace) = validation::capture(|| {
            discover_with_work(
                &image,
                &BTreeSet::from([0x1000]),
                &mut Budget::for_image(&image),
                &Checkpoint::never(),
                false,
                work.clone(),
                0,
            )
        });
        assert!(
            work.instructions.get() <= limit,
            "limit {limit}: work beyond the bound"
        );
        if !work.instruction_cut.get() {
            continue;
        }
        let last = trace.last().expect("a cut round is recorded");
        // 0x1100's complete walk in the same round memoised 0x1210..0x1220.
        let memoised = last.bodies.get(&0x1100).is_some_and(|b| !b.1);
        for (&at, &(bad, cut, end)) in &last.bodies {
            assert_eq!(
                bad, None,
                "limit {limit}: work cut labelled R6(a) in {at:#x}"
            );
            walk_cuts += usize::from(memoised && at == 0x1200 && cut && end >= 0x1210);
        }
        for (&at, n) in &last.nodes {
            assert!(
                !matches!(n.reason, Some(Reason::BodyInconsistent { .. })),
                "limit {limit}: R4 work cut labelled BodyInconsistent at {at:#x}"
            );
            r4_cuts += usize::from(
                n.reason == Some(Reason::NotJudged)
                    && n.rule == Some(Rule::R7)
                    && last.bodies.get(&at).is_none_or(|b| !b.1),
            );
        }
    }
    assert!(
        walk_cuts > 0 && r4_cuts > 0,
        "walk cuts at a memoised address {walk_cuts}, R4 cuts {r4_cuts}"
    );
}

/// R4's closed-form charge must equal the RVA-ordered pass at every decode
/// allowance, including each one where the last entries are refused.
///
/// Review L8 (r6b): the stride units R4 ticked are counted inside the stride
/// itself, and must equal, round by round, those of the same run forced
/// through the ordered pass: a cancel is seen at the same cadence on either
/// path, whatever formula the closed form uses.
#[test]
fn r4_closed_form_matches_the_ordered_pass_at_every_budget() {
    let mut f = Fixture::new();
    for (n, target) in [0x1100, 0x1200, 0x1300, 0x1400].into_iter().enumerate() {
        f.branch(0x1000 + 5 * n as u32, 0xe8, target);
    }
    f.put(0x1014, &[0xc3]);
    f.put(0x1100, &[0x90, 0xc3]);
    f.put(0x1200, &[0xb8, 1, 2, 3, 4, 0xc3]);
    f.put(0x1300, &[0xc3]);
    f.put(0x1400, &[0x8d, 0x44, 0x24, 0x04, 0xc3]);
    let full = compare_lab(&f, &[0x1000], None, 0);
    let used = full.usage.bounds["decode_bytes"].used;
    let units = |bytes: Option<u64>, ordered: bool| {
        r4::FORCE_ORDERED.with(|force| force.set(ordered));
        let (_, trace) = validation::capture(|| compare_lab(&f, &[0x1000], bytes, 0));
        r4::FORCE_ORDERED.with(|force| force.set(false));
        trace.iter().map(|r| r.r4_units).collect::<Vec<_>>()
    };
    let mut closed = 0;
    for bytes in (1..used + 40).map(Some).chain([None]) {
        let fast = units(bytes, false);
        let ordered = units(bytes, true);
        assert!(ordered.iter().all(|r| r.1 == 0), "forced ordered pass");
        let per_round = |rows: &[(u64, u64)]| rows.iter().map(|r| r.0).collect::<Vec<_>>();
        assert_eq!(
            per_round(&fast),
            per_round(&ordered),
            "R4 stride units at budget {bytes:?}"
        );
        assert!(fast.last().is_some_and(|r| r.0 > 0) || bytes.is_some());
        closed += fast.last().map_or(0, |r| r.1);
    }
    assert!(closed > 0, "the closed form ran in some round");
}

/// Ruling r6-3: a selection computed under a local relation cut publishes
/// neither SCC accounting nor cycles; the last complete round's survive.
#[test]
fn a_cut_selection_publishes_no_scc_accounting_or_cycles() {
    let mut f = Fixture::new();
    for n in 0..2 {
        let at = 0x1400 + 16 * n;
        f.branch(0x1000 + 10 * n, 0xe8, at);
        f.branch(0x1005 + 10 * n, 0xe8, at + 8);
        f.put(at, &[0x75, 6, 0xc3]);
        f.put(at + 8, &[0x75, 0xf6, 0xc3]);
    }
    f.put(0x1014, &[0xc3]);
    let complete = compare_lab(&f, &[0x1000], None, 0);
    assert!(complete.usage.bounds["scc_work"].used > 0);
    let image = f.image(true);
    let mut cuts = 0;
    for limit in 1..4000 {
        let work = Rc::new(Work {
            relation_limit: limit,
            ..Work::new()
        });
        let (out, trace) = validation::capture(|| {
            discover_with_work(
                &image,
                &BTreeSet::from([0x1000]),
                &mut Budget::for_image(&image),
                &Checkpoint::never(),
                false,
                work.clone(),
                0,
            )
        });
        if !work.relation_cut.get() {
            break;
        }
        cuts += 1;
        let expected = trace.len().checked_sub(2).map_or((0, 0, false, 0), |i| {
            let r = &trace[i];
            (r.scc_used, r.scc_limit, r.scc_cut, r.cycles)
        });
        let last = trace.last().expect("a cut round is recorded");
        assert_eq!(
            (last.scc_used, last.scc_limit, last.scc_cut, last.cycles),
            expected,
            "limit {limit}"
        );
        let bound = &out.usage.bounds["scc_work"];
        assert_eq!(
            (bound.used, bound.limit, bound.bound),
            (expected.0, expected.1, expected.2),
            "limit {limit}"
        );
    }
    assert!(cuts > 0);
}

/// Review P2/M4: many walks over one EH4 table with many targets. Each
/// pushed target is one relation unit, and a target goes to the next
/// judgement only when its funclet entry is new or its owner drops, so the
/// journal holds each target once however many walks meet it.
#[test]
fn many_walks_over_one_funclet_table_are_charged_and_journaled_once() {
    const TARGETS: u32 = 60;
    const WALKS: u32 = 40;
    let mut f = Fixture::new();
    for n in 0..TARGETS {
        f.word(0x3010 + 12 * n, 0xffff_fffe);
        f.ptr(0x3018 + 12 * n, 0x1400 + 4 * n);
        f.put(0x1400 + 4 * n, &[0xc3]);
    }
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    for k in 0..WALKS {
        let at = 0x1800 + 16 * k;
        f.branch(0x1000 + 5 * k, 0xe8, at);
        f.push(at, 0x3000);
        f.branch(at + 5, 0xe8, 0x1700);
        f.put(at + 10, &[0xc3]);
    }
    f.put(0x1000 + 5 * WALKS, &[0xc3]);
    let image = f.image(true);
    let work = Rc::new(Work {
        s2_sources: true,
        ..Work::new()
    });
    let (out, trace) = validation::capture(|| {
        discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        )
    });
    assert_eq!(
        decisions(&out),
        lab_decisions(&lab(&image, &[0x1000], None, 0))
    );
    let (judged, walked) = trace.last().expect("rounds").funclet_pushes;
    assert_eq!(walked, u64::from(WALKS * TARGETS), "every walk pushes them");
    assert_eq!(judged, u64::from(TARGETS), "each target journaled once");
    assert!(work.relations.get() >= walked, "every push is charged");
    // A relation bound between the pushes stops the walks locally and by
    // name, after the root's complete round.
    let work = Rc::new(Work {
        relation_limit: work.relations.get() - walked / 2,
        s2_sources: true,
        ..Work::new()
    });
    let cut = discover_with_work(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(work.relation_cut.get() && !work.instruction_cut.get());
    assert_eq!(work.relations.get(), work.relation_limit);
    assert!(
        cut.diagnostics.by_code("PE0370")[0]
            .message
            .contains(&format!("MAX_X86_RELATION_VISITS={}", work.relation_limit))
    );
    assert!(
        cut.candidates
            .iter()
            .all(|c| c.reason == Reason::NotJudged || out.candidates.contains(c)),
        "a cut changes no decision it does not refuse"
    );
    assert!(accepted(&cut).is_subset(&accepted(&out)));
    assert!(cut.candidates.iter().any(|c| c.reason == Reason::NotJudged));
}

/// A probe that answers `true` from its `polls + 1`-th ask on.
fn cancelling_after(polls: usize) -> crate::cancel::CancelProbe {
    let asks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::sync::Arc::new(move || asks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= polls)
}

/// Ten nodes: a table root at 0x1000 that proposes the nine others.
fn proposed_nodes() -> (Nodes, Vec<Proposal>) {
    let mut nodes = Nodes::default();
    nodes.insert(
        0x1000,
        Node {
            table: true,
            accepted: true,
            ..Node::default()
        },
    );
    nodes.seal_roots();
    let mut proposals = Vec::new();
    for n in 1..10u32 {
        nodes.insert(
            0x1000 + n,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        );
        proposals.push(Proposal {
            owner_id: 0,
            target_id: n,
            status: 0,
            call_like: true,
            ..Proposal::default()
        });
    }
    (nodes, proposals)
}

/// Review L7: a cancel inside `Judgement::prepare` drops no journal entry:
/// each one is either marked or still journaled.
#[test]
fn a_cancelled_prepare_keeps_every_unmarked_journal_entry() {
    let (nodes, _) = proposed_nodes();
    let never = Checkpoint::never();
    let mut support = Support::default();
    assert!(support.sync(&[], &nodes, &mut never.stride(1), &BTreeSet::new()));
    support.take_dirty();
    support.dirty.fill(false);
    let mut judgement = Judgement {
        pending: (0..10).map(|n| 0x1000 + n).collect(),
        ..Judgement::default()
    };
    let probe = cancelling_after(3);
    let checkpoint = Checkpoint::new(Some(&probe));
    assert!(!judgement.prepare(&nodes, &mut support, &mut checkpoint.stride(1)));
    let marked: BTreeSet<u32> = support
        .take_dirty()
        .into_iter()
        .map(|id| nodes.address(id as usize))
        .collect();
    assert_eq!(marked.len(), 3, "three ticks went through");
    let mut seen = marked;
    seen.extend(judgement.pending.iter().copied());
    assert_eq!(seen, (0..10).map(|n| 0x1000 + n).collect());
    // Resumed without a probe, the rest is marked.
    assert!(judgement.prepare(&nodes, &mut support, &mut never.stride(1)));
    assert!(judgement.pending.is_empty());
    assert_eq!(support.take_dirty().len(), 7);
}

/// Review L7: a cancel inside `Support::sync` leaves its adjacency holding
/// part of a batch. The cache is poisoned: no later sync or support pass
/// reads it, and the nodes are left as they were.
#[test]
fn a_cancelled_support_sync_is_never_read_again() {
    let (mut nodes, proposals) = proposed_nodes();
    let never = Checkpoint::never();
    let mut whole = Support::default();
    assert!(whole.sync(&proposals, &nodes, &mut never.stride(1), &BTreeSet::new()));
    assert_eq!(whole.outgoing[0].len(), 9);
    let mut support = Support::default();
    let probe = cancelling_after(4);
    let checkpoint = Checkpoint::new(Some(&probe));
    assert!(!support.sync(
        &proposals,
        &nodes,
        &mut checkpoint.stride(1),
        &BTreeSet::new()
    ));
    assert!(support.poisoned());
    assert!(support.outgoing[0].len() < 9, "the batch was cut part way");
    assert_eq!(support.indexed(), 0, "nothing was published as indexed");
    // A later round, without a probe: the cache refuses to be read.
    assert!(!support.sync(&proposals, &nodes, &mut never.stride(1), &BTreeSet::new()));
    let before: Vec<_> = nodes.iter().map(|(&at, n)| (at, n.clone())).collect();
    let mut examples = BTreeSet::new();
    assert_eq!(
        support.apply(&mut nodes, &mut examples, &mut never.stride(1)),
        0
    );
    let after: Vec<_> = nodes.iter().map(|(&at, n)| (at, n.clone())).collect();
    assert!(before == after && examples.is_empty());
}

/// Review L7: a cancel inside a support pass's reach update leaves its
/// inputs part updated. That pass's cache is poisoned: a later pass does not
/// judge from it, so an unsupported node is not demoted from half a closure.
#[test]
fn a_cancelled_reach_update_is_never_read_again() {
    let (mut nodes, proposals) = proposed_nodes();
    // 0x1009 has no proposer: unsupported, so a complete pass demotes it.
    let proposals = &proposals[..8];
    let never = Checkpoint::never();
    let mut whole = Support::default();
    assert!(whole.sync(proposals, &nodes, &mut never.stride(1), &BTreeSet::new()));
    let mut reference = nodes.clone();
    let mut examples = BTreeSet::new();
    assert_eq!(
        whole.apply(&mut reference, &mut examples, &mut never.stride(1)),
        1
    );
    let mut support = Support::default();
    assert!(support.sync(proposals, &nodes, &mut never.stride(1), &BTreeSet::new()));
    let probe = cancelling_after(2);
    let checkpoint = Checkpoint::new(Some(&probe));
    assert_eq!(
        support.apply(&mut nodes, &mut examples, &mut checkpoint.stride(1)),
        0
    );
    assert!(support.poisoned());
    assert!(nodes.get(&0x1009).is_some_and(|n| n.accepted));
    // The other pass of this round, then the next round's: both refuse.
    assert_eq!(
        support.apply(&mut nodes, &mut examples, &mut never.stride(1)),
        0
    );
    assert!(!support.sync(proposals, &nodes, &mut never.stride(1), &BTreeSet::new()));
    assert_eq!(
        support.apply(&mut nodes, &mut examples, &mut never.stride(1)),
        0
    );
    assert!(nodes.get(&0x1009).is_some_and(|n| n.accepted));
}

/// Review L7: what a cancelled run's output is. Discovery returns what it
/// built so far and the checkpoint says it was cancelled; every door then
/// answers `Cancelled` and buries that output, never a map built in part.
/// Wherever the cancel lands, a build either finished before the probe
/// answered, and equals the uncancelled map, or is `Cancelled`.
///
/// Review L3 (r6b2): the sweep steps over the checkpoint's polls, and the
/// stride polls once per `PER_ITEM` units, so on this small image a poll
/// need not land inside `Support::sync` or `Reach::update`. Those two are
/// covered where it matters by their own fixtures,
/// `a_cancelled_support_sync_is_never_read_again` and
/// `a_cancelled_reach_update_is_never_read_again`, which poll at a stride
/// of one unit so the cancel provably lands inside the batch or the update
/// (each asserts the part-made state), and show the poisoned cache is never
/// read again. Poisoning does not depend on where inside the cancel lands,
/// so one landing per site suffices; this sweep adds the whole-build answer
/// (finished and equal, or `Cancelled`).
#[test]
fn a_cancelled_build_is_cancelled_wherever_the_cancel_lands() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.branch(0x1005, 0xe8, 0x1300);
    f.put(0x100a, &[0xc3]);
    f.put(0x1200, &[0x75, 2, 0x90, 0x90, 0xc3]);
    f.branch(0x1300, 0xe8, 0x1400);
    f.put(0x1305, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    let image = f.image(true);
    let whole = FunctionMap::of(&image, None);
    let (mut cancelled, mut finished) = (0, 0);
    for polls in 0..400 {
        let options =
            crate::function_map::FunctionMapOptions::new().with_cancel(cancelling_after(polls));
        match FunctionMap::of_with(&image, None, &options) {
            Ok(map) => {
                assert!(map == whole, "an uncancelled build at {polls}");
                finished += 1;
            }
            Err(crate::cancel::Cancelled) => cancelled += 1,
        }
    }
    assert!(cancelled > 0 && finished > 0, "{cancelled} {finished}");
}

/// Review L-c: the non-call exception reads only the non-call nodes inside
/// each owned run, not every non-call node per owner: the relation work of
/// a sync is linear in owners plus non-call nodes.
#[test]
fn non_call_exceptions_cost_linear_relation_work() {
    const OWNERS: u32 = 2000;
    let checkpoint = Checkpoint::never();
    let work = Rc::new(Work::new());
    let mut nodes = BTreeMap::new();
    let mut bodies = BTreeMap::new();
    for n in 0..OWNERS {
        let at = 0x10_0000 + 16 * n;
        nodes.insert(
            at,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        );
        let mut body = Body::default();
        body.cover(at, at + 1, false, false);
        body.code.starts.push(at);
        body.code.flags.push(0x11);
        body.strong.starts.push(at);
        body.strong.flags.push(0x11);
        bodies.insert(at, body);
        // A non-call accepted node outside every owner's runs.
        nodes.insert(
            0x80_0000 + n,
            Node {
                accepted: true,
                ..Node::default()
            },
        );
    }
    let graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
    assert!(!work.cut.get());
    assert!(
        work.relations.get() < 16 * u64::from(OWNERS),
        "{} relation units for {OWNERS} owners and {OWNERS} non-call nodes",
        work.relations.get()
    );
    drop(graph);
}

/// The H1 shape: thousands of call targets falling into one common 64 KB
/// block. Every walk falls through the shared nops to the block's `ret`,
/// and within a round the memo makes each repeat free of decode bytes, so
/// only the instruction-work bound stops it. Starts every 16 bytes, so `n`
/// targets ask about `n * 32K` visits in one round.
fn shared_block_image(targets: u32) -> PeImage {
    let block = 0x2_0000u32;
    let mut code = vec![0xcc; 0x3_0000];
    for n in 0..targets {
        let at = 0x1000 + 5 * n;
        let index = (at - 0x1000) as usize;
        code[index] = 0xe8;
        code[index + 1..index + 5].copy_from_slice(&(block + 16 * n - at - 5).to_le_bytes());
    }
    code[(5 * targets) as usize] = 0xc3;
    code[(block - 0x1000) as usize..(block - 0x1000 + 0x1_0000) as usize].fill(0x90);
    code[(block - 0x1000 + 0x1_0000) as usize] = 0xc3;
    let rel = [0, 0x10, 3, 0, 12, 0, 0, 0, 0, 0x30, 0, 0];
    test_image::build(
        false,
        &[
            (".text", 0x1000, test_image::CODE, code),
            (".rdata", 0x3_1000, test_image::RDATA, vec![0; 4]),
            (".reloc", 0x3_2000, test_image::RDATA, rel.to_vec()),
        ],
        &[(5, 0x3_2000, 12)],
        0x1000,
    )
}

/// Review H1 (r6b2): the instruction-work bound follows the image's decode
/// budget, so the H1 shape stops at about 2.97 visits per budget byte (1.25
/// until task X86-DUMP-BOUNDS) with a
/// local, named cut, and what it retains is a small multiple of that budget
/// rather than of the fixed 333M-visit ceiling (which would let this 196 KB
/// code section retain about 4,000 * 32K visits * 17 B = 2.2 GB of bodies).
#[test]
fn hostile_shared_block_retains_a_multiple_of_the_image_budget() {
    let image = shared_block_image(4000);
    let mut budget = Budget::for_image(&image);
    let byte_limit = budget.byte_limit;
    assert_eq!(byte_limit, 4 * 0x3_0000 + (1 << 20));
    let work = Rc::new(Work::for_image(&image, byte_limit));
    // Checked before the run: with the fixed ceiling the run is 2.2 GB.
    assert!(
        work.instruction_limit <= 3 * byte_limit,
        "the visit limit {} follows the {byte_limit}-byte budget",
        work.instruction_limit
    );
    let (out, trace) = validation::capture(|| {
        discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut budget,
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        )
    });
    assert!(work.instruction_cut.get() && work.cut.get());
    assert_eq!(work.instructions.get(), work.instruction_limit);
    // The shared decode budget did not bind: each repeat walk was free.
    assert!(!out.usage.bounds["decode_bytes"].bound);
    assert!(out.usage.bounds["instruction_visits"].bound);
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains(&format!(
            "MAX_X86_DISCOVERY_VISITS={}: used {}",
            work.instruction_limit, work.instruction_limit
        )),
        "{summary}"
    );
    assert!(summary.contains("local cut=true"));
    let peak = trace.iter().map(|t| t.retained).max().expect("rounds");
    eprintln!(
        "H1 shape: byte_limit={byte_limit} visits={} retained peak={peak} ({:.2} x byte_limit) decode entries/pages={:?}",
        work.instructions.get(),
        peak as f64 / byte_limit as f64,
        trace.last().map(|t| t.decode)
    );
    // 16 until task X86-DUMP-BOUNDS raised the visit share of the budget
    // from 80/64 to 190/64, which real dump modules need and which this
    // shape spends in full: 2,293,760 visits became 5,447,680. Retained rose
    // less, 18,533,576 bytes (10.10 budgets) to 34,262,472 (18.67), measured
    // 2026-11-03 and 2026-11-06. The figure is structural, not timed, so the
    // bound is it plus 12%: room for a field, not for another share.
    assert!(
        peak <= 21 * byte_limit,
        "retained {peak} bytes for a {byte_limit}-byte budget"
    );
}

/// Review M3 (r6b2): an invariant check broken in a release build is a
/// local named cut, not a panic of the host. The test-only hook breaks the
/// EH4-targets invariant before round 2 and silences its debug assertion,
/// as a future bug would meet a release build.
#[test]
fn a_broken_invariant_is_a_named_local_cut_not_a_panic() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    // Round 1's check passes; round 2's finds the targets corrupted.
    let (out, fired) = broken(Invariant::Eh4Fixed, 1, || f.run(&[0x1000]));
    assert!(fired);
    let out = out.expect("a broken invariant does not panic");
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains("invariant check failed=EH4 targets are fixed before the rounds"),
        "{summary}"
    );
    assert!(summary.contains("local cut=true"), "{summary}");
    assert!(
        out.diagnostics
            .by_code("PE0115")
            .iter()
            .any(|d| d.message.contains("independent work bound reached=true"))
    );
    // Round 1's walk stands; the target it proposed was never walked.
    assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
}

/// Review H1 (r6b2): the proposal and dispatch-slot bounds, crossed in
/// round 3, are local named cuts that keep the start settled in round 2.
#[test]
fn proposal_and_dispatch_slot_bounds_are_local_and_named() {
    // Root 0x1000 calls A = 0x1100; A calls B = 0x1200; B either calls C
    // (a third proposal) or dispatches through an eight-slot table.
    let shape = |table: bool| {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1100);
        f.put(0x1005, &[0xc3]);
        f.branch(0x1100, 0xe8, 0x1200);
        f.put(0x1105, &[0xc3]);
        if table {
            f.put(0x1200, &[0xff, 0x24, 0x85]);
            f.ptr(0x1203, 0x3000);
            for n in 0..8 {
                f.ptr(0x3000 + n * 4, 0x1400);
            }
        } else {
            f.branch(0x1200, 0xe8, 0x1300);
            f.put(0x1205, &[0xc3]);
        }
        f.put(0x1300, &[0xc3]);
        f.put(0x1400, &[0xc3]);
        f
    };
    for (table, work) in [
        (
            false,
            Work {
                proposal_limit: 2,
                ..Work::new()
            },
        ),
        (
            true,
            Work {
                slot_limit: 3,
                ..Work::new()
            },
        ),
    ] {
        let f = shape(table);
        let whole = f.run(&[0x1000]);
        assert!(accepted(&whole).contains(&0x1200), "{table}");
        let image = f.image(true);
        let work = Rc::new(Work {
            s2_sources: true,
            ..work
        });
        let out = discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        );
        assert_eq!(
            (work.proposal_cut.get(), work.slot_cut.get()),
            (!table, table)
        );
        assert!(work.cut.get() && !work.instruction_cut.get());
        assert_eq!(accepted(&out), BTreeSet::from([0x1100]), "{table}");
        assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
        let summary = &out.diagnostics.by_code("PE0370")[0].message;
        let named = if table {
            "dispatch slot reads 3/3, cut=true"
        } else {
            "proposals 2/2, cut=true"
        };
        assert!(summary.contains(named), "{summary}");
        assert!(summary.contains("local cut=true"));
        let bound = if table {
            "dispatch_slot_reads"
        } else {
            "proposals"
        };
        assert!(out.usage.bounds[bound].bound);
    }
}

/// The M1 shape: a small file whose executable section declares `virtual`
/// bytes of zero fill behind 512 bytes of raw data, with a root every
/// 64 KiB of it. Zero fill decodes as `add [eax], al`, two bytes each, so
/// each root's walk decodes the fill up to the next root: the decode budget
/// (`4 * declared code + 1 MiB`) follows the declared size, not the file.
fn zero_fill_image(virtual_size: u32) -> (PeImage, BTreeSet<u32>) {
    let fill = 0x2000u32;
    let after = fill + virtual_size;
    let rel = [0, 0, 0, 0, 12, 0, 0, 0, 0, 0x30, 0, 0];
    let mut rel = rel.to_vec();
    rel[..4].copy_from_slice(&after.to_le_bytes());
    let mut file = test_image::build_file(
        false,
        &[
            (".text", 0x1000, test_image::CODE, vec![0xc3; 0x10]),
            (".zero", fill, test_image::CODE, vec![0; 0x200]),
            (".rdata", after, test_image::RDATA, vec![0; 4]),
            (".reloc", after + 0x1000, test_image::RDATA, rel),
        ],
        &[(5, after + 0x1000, 12)],
        0x1000,
    );
    // The second section header's VirtualSize: PE32's table follows the
    // 0xE0-byte optional header.
    let header = test_image::OPTIONAL_HEADER + 0xE0 + 40;
    file[header + 8..header + 12].copy_from_slice(&virtual_size.to_le_bytes());
    let image = PeImage::load(&file).expect("the zero-fill image loads");
    let roots = (0..virtual_size / 0x1_0000)
        .map(|n| fill + 0x1_0000 * n)
        .collect();
    (image, roots)
}

/// Review M1 (r6b2): the zero-fill shape is held to the decode-cache
/// allowance, `2 * backed + 65,536` entries and `4 * ceil(backed / 256) +
/// 1,024` pages, with a local named cut, while the shared decode budget
/// stays the laboratory's (33 MiB here, from the declared 8 MiB). Measured
/// before the allowance (2026-10-27): 4,194,304 entries, 32,768 pages and
/// 176.6 MB retained from 512 backed bytes; at a 64 MiB section, the
/// 256 MiB budget cap, that scales to about 4.4 GB.
#[test]
fn hostile_zero_fill_section_is_held_to_the_backed_bytes() {
    let (image, roots) = zero_fill_image(8 << 20);
    assert_eq!(roots.len(), 128);
    let mut budget = Budget::for_image(&image);
    let byte_limit = budget.byte_limit;
    assert!(
        byte_limit > 32 << 20,
        "the shared budget follows declared size"
    );
    let work = Rc::new(Work::for_image(&image, byte_limit));
    let backed = work.backed.bytes;
    assert!(backed <= 0x1000, "{backed} backed bytes");
    assert_eq!(
        (work.cache_entry_limit, work.cache_page_limit),
        (
            2 * backed as usize + 65_536,
            4 * backed.div_ceil(256) as usize + 1_024
        )
    );
    let (out, trace) = validation::capture(|| {
        discover_with_work(
            &image,
            &roots,
            &mut budget,
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        )
    });
    let peak = trace.iter().map(|t| t.retained).max().expect("rounds");
    let (entries, pages) = trace.last().expect("rounds").decode;
    let (unbacked, unbacked_pages) = (work.unbacked_entries.get(), work.unbacked_pages.get());
    eprintln!(
        "M1 shape: backed={backed} byte_limit={byte_limit} decoded={} visits={} retained peak={peak} decode entries/pages=({entries}, {pages}) unbacked=({unbacked}, {unbacked_pages})",
        out.usage.bounds["decode_bytes"].used,
        work.instructions.get(),
    );
    assert!(work.cache_entry_cut.get() && !work.cache_page_cut.get() && work.cut.get());
    assert!(!work.instruction_cut.get() && !out.usage.bounds["decode_bytes"].bound);
    // C1 finding 6: the counts the message shows never exceed their limits.
    assert!(unbacked <= work.cache_entry_limit && unbacked_pages <= work.cache_page_limit);
    assert!(out.usage.bounds["unbacked_decode_entries"].bound);
    assert!(!out.usage.bounds["unbacked_decode_pages"].bound);
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains(&format!(
            "decode cache allowance over {backed} backed executable bytes: unbacked entries {unbacked}/{}, cut=true, unbacked pages {unbacked_pages}/{}, cut=false; decode cache holds {entries} entries, {pages} pages",
            work.cache_entry_limit, work.cache_page_limit
        )),
        "{summary}"
    );
    assert!(summary.contains("local cut=true"));
    // Retained: the allowance's entries and pages, the bodies of the walks
    // they let run, and the rest; about 5 MB, not 176.6 MB.
    assert!(
        peak <= 8 << 20,
        "retained {peak} bytes from {backed} backed bytes"
    );
}

/// Run `run` with the invariant `site` broken after its first `pass` checks
/// (`INJECT_INVARIANT`): its result, or the panic it raised, and whether the
/// injected check failed.
fn broken<T>(
    site: Invariant,
    pass: u32,
    run: impl FnOnce() -> T,
) -> (std::thread::Result<T>, bool) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INJECT_INVARIANT.with(|c| c.set(None));
            INVARIANT_FIRED.with(|c| c.set(false));
        }
    }
    INJECT_INVARIANT.with(|c| c.set(Some((site, pass))));
    let reset = Reset;
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
    let fired = INVARIANT_FIRED.with(Cell::get);
    drop(reset);
    (out, fired)
}

/// One root whose calls reach every invariant check: a jump table read by
/// one walk (0x11fc falls into it) and replayed by another (0x1200), a
/// misaligned pair whose strong instructions conflict (0x1600, 0x1601), and
/// a call chain that takes several rounds (0x1700), and an unseeded
/// `jmp [iat]` thunk whose R4 judgement reads the IAT (0x1900, C1e2
/// re-review P3-1).
fn every_check_fixture() -> Fixture {
    let mut f = Fixture::new();
    for (n, target) in [0x1200, 0x11fc, 0x1600, 0x1601, 0x1700, 0x1900]
        .into_iter()
        .enumerate()
    {
        f.branch(0x1000 + 5 * n as u32, 0xe8, target);
    }
    f.put(0x101e, &[0xc3]);
    f.put(0x1900, &[0xff, 0x25]);
    f.ptr(0x1902, 0x3da0);
    iat_directory(&mut f);
    f.put(0x11fc, &[0x90; 4]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x1800);
    f.ptr(0x1800, 0x1400);
    f.ptr(0x1804, 0x1420);
    f.branch(0x1400, 0xe8, 0x1500);
    f.put(0x1405, &[0xc3]);
    f.put(0x1420, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    f.put(0x1600, &[0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3]);
    f.branch(0x1700, 0xe8, 0x1710);
    f.put(0x1705, &[0xc3]);
    f.branch(0x1710, 0xe8, 0x1720);
    f.put(0x1715, &[0xc3]);
    f.put(0x1720, &[0xc3]);
    f
}

/// C1 findings 1 and 5: every invariant check, broken on its own by its
/// own injection point, is a local cut named in PE0370 and PE0115 in a
/// release build, never a panic of the host. The converted panic sites
/// (dispatch replay, walked start, local judgement, the four containment
/// lookups, the arena index) are among them.
#[test]
fn every_invariant_site_is_a_named_local_cut_in_a_release_build() {
    let f = every_check_fixture();
    let clean = f.run(&[0x1000]);
    assert!(
        !clean.diagnostics.by_code("PE0370")[0]
            .message
            .contains("local cut=true")
    );
    assert!(!clean.usage.bounds["invariant_checks"].bound);
    assert_eq!(clean.usage.bounds["invariant_checks"].used, 0);
    for site in Invariant::ALL {
        // EH4 is checked before each round; its injection corrupts the
        // targets themselves, so it is broken from round 2 on.
        let pass = u32::from(site == Invariant::Eh4Fixed);
        let (out, fired) = broken(site, pass, || f.run(&[0x1000]));
        let out = out.unwrap_or_else(|_| panic!("{site:?}: a broken invariant panicked"));
        assert!(fired, "{site:?}: the fixture never reaches this check");
        let summary = &out.diagnostics.by_code("PE0370")[0].message;
        assert!(
            summary.contains(&format!("invariant check failed={}", site.name())),
            "{site:?}: {summary}"
        );
        assert!(summary.contains("local cut=true"), "{site:?}: {summary}");
        // The structured rows are what a reader of cuts holds to, and no
        // other row carries this cut (X86-DUMP-BOUNDS re-review MEDIUM 2).
        let row = &out.usage.bounds["invariant_checks"];
        assert!(row.bound && row.used == 1 && row.limit == 0, "{site:?}");
        assert!(
            out.diagnostics
                .by_code("PE0115")
                .iter()
                .any(|d| d.message.contains("independent work bound reached=true")),
            "{site:?}"
        );
    }
}

/// Task X86-REVIEWFIX (adversarial review Low 3): an accepted start whose
/// evidence list is empty (broken here by injection, as a future bug would
/// leave it) is not dropped silently: it is a `NotJudged` candidate and the
/// named cut, and every start the clean run accepted is still published as
/// a start or a candidate.
#[test]
fn an_accepted_start_without_evidence_is_a_named_cut_and_a_candidate() {
    let f = every_check_fixture();
    let clean = f.run(&[0x1000]);
    let accepted: BTreeSet<u32> = clean.accepted.iter().map(|&(at, _)| at).collect();
    assert!(!accepted.is_empty());
    let (out, fired) = broken(Invariant::AcceptedHasEvidence, 0, || f.run(&[0x1000]));
    let out = out.expect("a broken invariant does not panic");
    assert!(fired);
    let first = *accepted.first().unwrap();
    assert!(
        out.candidates
            .iter()
            .any(|c| c.start == first && c.reason == Reason::NotJudged),
        "the first accepted start is a NotJudged candidate: {:?}",
        out.candidates
    );
    assert!(!out.accepted.iter().any(|&(at, _)| at == first));
    for at in &accepted {
        assert!(
            out.accepted.iter().any(|&(a, _)| a == *at)
                || out.candidates.iter().any(|c| c.start == *at),
            "{at:#x} vanished"
        );
    }
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains("invariant check failed=an accepted start has evidence"),
        "{summary}"
    );
}

/// One import descriptor whose IAT slot 0x3da0 an unseeded `jmp [iat]`
/// thunk reads (the data of `an_unseeded_iat_thunk_has_the_r4_reason`).
fn iat_directory(f: &mut Fixture) {
    for (at, value) in [
        (0x3d00, 0x3d80),
        (0x3d0c, 0x3d50),
        (0x3d10, 0x3da0),
        (0x3d80, 0x8000_0001),
        (0x3da0, 0x8000_0001),
    ] {
        f.word(at, value);
    }
    f.data[0xd50..0xd5d].copy_from_slice(b"kernel32.dll\0");
}

/// C1e2 re-review P3-1: an IAT fill walk that visits a different number
/// of slots than its count walk is a broken invariant, named in PE0370,
/// never a refusal of the file (PE0091); R4 then has no IAT evidence.
#[test]
fn an_iat_fill_walk_mismatch_is_an_invariant_not_a_source_refusal() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x25]);
    f.ptr(0x1202, 0x3da0);
    iat_directory(&mut f);
    let clean = f.run(&[0x1000]);
    assert_eq!(
        reason(&clean, 0x1200),
        Some(Reason::ImportThunk { iat_rva: 0x3da0 })
    );
    let (out, fired) = broken(Invariant::IatFillWalk, 0, || f.run(&[0x1000]));
    let out = out.unwrap_or_else(|_| panic!("a fill-walk mismatch panicked"));
    assert!(fired, "R4 never read the IAT");
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains("invariant check failed=the IAT fill walk visits the counted slots"),
        "{summary}"
    );
    assert!(
        out.diagnostics
            .by_code(diagnostics::FUNCTION_MAP_SOURCE_REFUSED)
            .is_empty(),
        "a broken invariant is not a source refusal"
    );
    assert_ne!(
        reason(&out, 0x1200),
        Some(Reason::ImportThunk { iat_rva: 0x3da0 })
    );
}

/// C1d2 (opus P3-2): a walk state with no decode page is a broken
/// invariant, named as one, and never reported as the retained-bytes cut.
#[test]
fn a_walk_state_without_a_page_is_an_invariant_not_a_ceiling_cut() {
    let f = every_check_fixture();
    let (out, fired) = broken(Invariant::WalkStatePage, 0, || f.run(&[0x1000]));
    let out = out.unwrap_or_else(|_| panic!("a missing page panicked"));
    assert!(fired, "the walk never asked for a walk state");
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains("invariant check failed=a visited instruction has a decode page"),
        "{summary}"
    );
    assert!(
        summary.contains(&format!(
            "MAX_X86_RETAINED_BYTES={}: peak ",
            crate::limits::MAX_X86_RETAINED_BYTES
        )) && summary
            .split("MAX_X86_RETAINED_BYTES=")
            .nth(1)
            .is_some_and(|rest| rest
                .split(';')
                .next()
                .is_some_and(|s| s.ends_with("cut=false"))),
        "a missing page is not the retained-bytes cut: {summary}"
    );
}

/// C1 finding 3: a view refresh stopped by a broken check leaves the views
/// half-refreshed, and nothing reads them: at a round's start no walk is
/// made from the boundaries, and after a judgement no walk is proposed.
#[test]
fn a_failed_view_refresh_is_never_read() {
    let f = every_check_fixture();
    let (out, trace) =
        validation::capture(|| broken(Invariant::TableBitsRoundStart, 0, || f.run(&[0x1000])));
    let (out, fired) = out;
    assert!(fired && out.is_ok());
    let last = trace.last().expect("the cut round is recorded");
    assert_eq!(last.round, 1);
    assert!(last.bodies.is_empty(), "walked: {:?}", last.bodies);
    let (out, trace) =
        validation::capture(|| broken(Invariant::TableBitsNext, 0, || f.run(&[0x1000])));
    let (out, fired) = out;
    assert!(fired && out.is_ok());
    let cut = trace.last().expect("the cut round is recorded");
    assert!(
        cut.pending.is_empty(),
        "round {} proposed walks from half-refreshed views: {:?}",
        cut.round,
        cut.pending
    );
    // The same round without the cut does propose walks.
    let (_, clean) = validation::capture(|| f.run(&[0x1000]));
    let same = clean.iter().find(|t| t.round == cut.round).expect("round");
    assert!(!same.pending.is_empty());
}

/// C1 finding 4: a walk of a node that already has a body is refused before
/// its proposals could be published, so they are cut like any cut walk's.
#[test]
fn a_refused_second_walk_cuts_its_proposals() {
    let f = every_check_fixture();
    let (out, trace) = validation::capture(|| broken(Invariant::BodyOnce, 0, || f.run(&[0x1000])));
    let (out, fired) = out;
    assert!(fired && out.is_ok());
    let round = trace.last().expect("the cut round is recorded");
    let from_root: Vec<_> = round.proposals.iter().filter(|p| p.0 == 0x1000).collect();
    assert!(!from_root.is_empty());
    assert!(
        from_root.iter().all(|p| p.2),
        "the refused walk's proposals stay uncut: {from_root:?}"
    );
    // Its rows were dropped: the root has no body.
    assert!(!round.bodies.contains_key(&0x1000));
}

/// C1 finding 1: the arena refuses a body whose positions would not fit its
/// 32-bit indexes, dropping its rows, instead of panicking.
#[test]
fn an_arena_overflow_drops_the_open_body() {
    let mut bodies = Bodies::default();
    let free = |_, _| true;
    bodies.begin();
    assert!(bodies.cover(0x1000, 0x1001, false, false, free));
    assert!(bodies.room(1, free));
    bodies.push_reserved(0x1000, 0x11);
    assert_eq!(
        bodies.finish(0, 0x1000, bodies::Scalars::default(), 0, free),
        bodies::Finish::Overflow
    );
    assert!(!bodies.walked(0) && bodies.len() == 0);
    bodies.begin();
    assert!(bodies.cover(0x1000, 0x1001, false, false, free));
    assert!(bodies.room(1, free));
    bodies.push_reserved(0x1000, 0x11);
    assert_eq!(
        bodies.finish(
            0,
            0x1000,
            bodies::Scalars::default(),
            u32::MAX as usize,
            free
        ),
        bodies::Finish::Stored
    );
    let body = bodies.get(0).expect("stored");
    assert_eq!((body.owners.len(), body.starts), (1, &[0x1000][..]));
}

/// C1b part 2: the rules every weight is derived by, checked from first
/// principles. A heap block holds at least its size rounded up to 16 bytes
/// and a 16-byte header, and above 16 KiB its size rounded up to a 4 KiB
/// page; a hash table of b buckets holds at most 7b/8 items, and while it
/// grows to 2b, both tables and both control groups; a vector that doubles
/// holds at most twice its elements, and while it grows, its old block too.
#[test]
fn the_weight_rules_bound_what_std_and_the_heap_hold() {
    for size in [
        1usize,
        15,
        16,
        17,
        100,
        512,
        513,
        1000,
        1024,
        1376,
        4097,
        16 << 10,
        (16 << 10) + 1,
        1 << 20,
        (1 << 20) + 1,
    ] {
        let block = heap_block(size);
        assert!(block >= (size.div_ceil(16) * 16 + 16) as u64, "{size}");
        // The low-fragmentation heap's granularity is 1/16 of the size's
        // power-of-two range above 512 bytes.
        if size > 512 && size <= 16 << 10 {
            let granularity = size.next_power_of_two() / 16;
            assert!(block >= (size.div_ceil(granularity) * granularity + 16) as u64);
        }
        if size > 16 << 10 {
            assert!(block >= (size.div_ceil(4096) * 4096 + 48) as u64, "{size}");
            assert!(block - size as u64 <= LARGE_BLOCK_SLACK, "{size}");
        }
    }
    for slot in [8usize, 12, 16] {
        for buckets in [32u64, 64, 1 << 10, 1 << 20] {
            let items = buckets * 7 / 8;
            let held = 3 * buckets * (slot as u64 + 1) + 2 * 16;
            assert!(hash_unit(slot) * items >= held, "{slot} {buckets}");
        }
    }
    assert_eq!(vec_unit(8), 3 * 8);
    // A B-tree node, internal: 8 + 2 + 2 + 11 keys + 11 values, aligned to
    // 8, and 12 edges; a further element is a fifth of the first.
    assert_eq!(btree_node(4, 4), 104 + 96);
    assert_eq!(btree_node(4, 0), 56 + 96);
    assert_eq!(btree_node(4, 24), 320 + 96);
    assert!(btree_first(4, 4) >= 200 + 16);
    assert!(btree_more(4, 4) * 5 >= btree_first(4, 4));
}

/// C1b part 2: each per-unit weight is at least the sum, from first
/// principles, of what it names: a hash item `24/7 (slot + 1)`, a further
/// B-tree element a fifth of a node's heap block, a vector element three
/// times its size (C1d: twice for a node's kept lists, with one list's
/// growth charged once). Documentation of the derivation; the allocator
/// test (`tests/x86_counted_bytes.rs`) is what holds a weight to bytes.
#[test]
fn the_per_unit_weights_cover_what_they_name() {
    use std::mem::size_of;
    let hash = |slot: usize| (24.0 * (slot as f64 + 1.0) / 7.0).ceil() as u64;
    let set_more = ((56 + 96 + 16) as f64 / 5.0).ceil() as u64;
    let slot = hash(size_of::<(u32, Option<u32>)>()) + set_more + 3 * 4 + 3 * 8;
    assert!(SLOT_BYTES >= slot, "{SLOT_BYTES} < {slot}");
    let jump = hash(size_of::<(u32, Option<Jump>)>()) + 2 * set_more;
    assert!(JUMP_BYTES >= jump, "{JUMP_BYTES} < {jump}");
    let edge = 4 * 3 * size_of::<usize>() as u64;
    assert!(SUPPORT_EDGE_BYTES >= edge, "{SUPPORT_EDGE_BYTES} < {edge}");
    // A node (C1d part 2: phase-aware): at least, kept, its row,
    // address-index item, journal ids and order id at twice their size (u32
    // ids, C1c lever 4); its support headers and bits; its judgement and R4
    // row. Then one kept list's growth, at least the row's, and the largest
    // phase, at least a full containment pass's and the sparse cache's.
    let row =
        2 * size_of::<nodes::Slot>() as u64 + hash(size_of::<(u32, usize)>()) + (8 * 2 + 2) * 4;
    assert!(nodes::NODE_BYTES >= row, "{} < {row}", nodes::NODE_BYTES);
    const {
        assert!(support::NODE_BYTES >= 2 * 2 * size_of::<Vec<usize>>() as u64 + 2 * (32 + 8));
        assert!(judgement::NODE_BYTES >= 2 * size_of::<Option<Node>>() as u64);
        assert!(NODE_GROWTH >= size_of::<nodes::Slot>() as u64);
        assert!(
            NODE_KEPT
                >= nodes::NODE_BYTES
                    + support::NODE_BYTES
                    + views::NODE_BYTES
                    + judgement::NODE_BYTES
                    + r4::NODE_BYTES
        );
        assert!(phase_bytes(&NODE_PHASES) >= relations::SELECTION_NODE_BYTES);
        assert!(phase_bytes(&NODE_PHASES) >= components::NODE_BYTES);
        assert!(NODE_BYTES == NODE_KEPT + NODE_GROWTH + phase_bytes(&NODE_PHASES));
    }
    let phases: Vec<String> = NODE_PHASES
        .iter()
        .map(|(name, bytes)| format!("{name} {bytes}"))
        .collect();
    println!(
        "weights: chain {CHAIN_BYTES}, span {SPAN_BYTES}, slot {SLOT_BYTES}, jump {JUMP_BYTES}, support edge {SUPPORT_EDGE_BYTES}, index slot {INDEX_SLOT_BYTES}, node {NODE_BYTES} = kept {NODE_KEPT} (nodes {}, support {}, views {}, judgement {}, r4 {}) + growth {NODE_GROWTH} + phase {} (selection {}, components {}; {})",
        nodes::NODE_BYTES,
        support::NODE_BYTES,
        views::NODE_BYTES,
        judgement::NODE_BYTES,
        r4::NODE_BYTES,
        phase_bytes(&NODE_PHASES),
        relations::SELECTION_NODE_BYTES,
        components::NODE_BYTES,
        phases.join(", ")
    );
}

/// C1b part 3: a record whose index would equal the limit is refused, so
/// the index `u32::MAX`, the "no body" sentinel, is never stored.
#[test]
fn a_record_index_at_the_limit_is_refused() {
    let mut bodies = Bodies::default();
    let free = |_, _| true;
    // Empty bodies: only the record index can reach the limit.
    for node in 0..2 {
        bodies.begin();
        let finished = bodies.finish(node, 0x1000, bodies::Scalars::default(), 1, free);
        let expected = if node == 0 {
            bodies::Finish::Stored
        } else {
            bodies::Finish::Overflow
        };
        assert_eq!(finished, expected, "node {node}");
    }
    assert!(bodies.walked(0) && !bodies.walked(1) && bodies.len() == 1);
}

/// Discovery with the production limits for `image`, and with the same
/// limits but no decode-cache allowance; the first run's trace too.
fn with_and_without_allowance(
    image: &PeImage,
    roots: &BTreeSet<u32>,
) -> (Output, Rc<Work>, Vec<validation::RoundTrace>, Output) {
    let mut budget = Budget::for_image(image);
    let byte_limit = budget.byte_limit;
    let work = Rc::new(Work::for_image(image, byte_limit));
    let (with, trace) = validation::capture(|| {
        discover_with_work(
            image,
            roots,
            &mut budget,
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        )
    });
    let without = discover_with_work(
        image,
        roots,
        &mut Budget::for_image(image),
        &Checkpoint::never(),
        false,
        Rc::new(Work::for_budget(byte_limit)),
        0,
    );
    (with, work, trace, without)
}

/// C1 finding 2: the allowance charges only entries at unbacked RVAs. Each
/// shape holds more decode entries in all than the allowance B2 applied to
/// every entry (`2 X + 65,536`), so that version cut it work-wide and froze
/// the backed code's discovery; charged only for the unbacked ones it does
/// not bind, and every decision equals a run with no allowance at all.
fn assert_allowance_spares_backed_code(name: &str, image: &PeImage, roots: &BTreeSet<u32>) {
    let (with, work, trace, without) = with_and_without_allowance(image, roots);
    let backed = work.backed.bytes;
    let (entries, pages) = trace.last().expect("rounds").decode;
    eprintln!(
        "{name}: backed={backed} entries={entries} pages={pages} unbacked=({}, {}) limits=({}, {})",
        work.unbacked_entries.get(),
        work.unbacked_pages.get(),
        work.cache_entry_limit,
        work.cache_page_limit
    );
    assert!(
        entries as u64 > 2 * backed + 65_536,
        "{name}: {entries} entries would not have crossed the old allowance over {backed} bytes"
    );
    assert!(!work.cut.get(), "{name}: a cut");
    assert!(!with.usage.bounds["unbacked_decode_entries"].bound);
    assert!(!with.usage.bounds["unbacked_decode_pages"].bound);
    assert!(
        work.unbacked_entries.get() > 0,
        "{name}: no zero fill was decoded"
    );
    assert_eq!(decisions(&with), decisions(&without), "{name}");
    assert!(
        !accepted(&with).is_empty(),
        "{name}: nothing was discovered"
    );
}

/// A dump of a code section of `pages` pages, of which those with
/// `n % 10 < 3` were captured (about 30%): the others read as zero fill.
/// The root calls each uncaptured stretch's first byte, whose walk decodes
/// the fill (`add [eax], al`) into the next captured stretch, a nop slide
/// to its `ret`; and two captured pages' first bytes.
fn partial_capture_image(pages: u32) -> (PeImage, BTreeSet<u32>) {
    use remu64::memory::{MemoryTrait as _, OwnedMemory};
    let captured = |n: u32| n % 10 < 3;
    let mut code = vec![0x90u8; (pages * 0x1000) as usize];
    for n in 0..pages {
        if captured(n) && !captured(n + 1) {
            code[(n * 0x1000 + 0xfff) as usize] = 0xc3;
        }
    }
    let mut at = 0x1000u32;
    let mut call = |code: &mut Vec<u8>, target: u32| {
        let i = (at - 0x1000) as usize;
        code[i] = 0xe8;
        code[i + 1..i + 5].copy_from_slice(&target.wrapping_sub(at + 5).to_le_bytes());
        at += 5;
    };
    for n in (0..pages).filter(|&n| !captured(n) && captured(n - 1)) {
        call(&mut code, 0x1000 + n * 0x1000);
    }
    call(&mut code, 0x1000 + 10 * 0x1000);
    call(&mut code, 0x1000 + 21 * 0x1000 + 0x10);
    let end = 0x1000 + pages * 0x1000;
    let rel = [0, 0, 0, 0, 12, 0, 0, 0, 0, 0x30, 0, 0];
    let mut rel = rel.to_vec();
    rel[..4].copy_from_slice(&end.to_le_bytes());
    let file = test_image::build_file(
        false,
        &[
            (".text", 0x1000, test_image::CODE, code),
            (".rdata", end, test_image::RDATA, vec![0; 4]),
            (".reloc", end + 0x1000, test_image::RDATA, rel),
        ],
        &[(5, end + 0x1000, 12)],
        0x1000,
    );
    let image = PeImage::load(&file).expect("the file loads");
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).expect("maps");
    let base = image.base();
    for n in (0..pages).filter(|&n| !captured(n)) {
        memory
            .unmap(base + 0x1000 + u64::from(n) * 0x1000, 0x1000)
            .expect("unmaps");
    }
    let dump = PeImage::from_mapped_memory(&memory, base).expect("the dump reads");
    (dump, BTreeSet::from([0x1000]))
}

#[test]
fn a_partially_captured_dump_keeps_its_backed_decisions() {
    let (image, roots) = partial_capture_image(640);
    let backed = Backed::of(&image).bytes;
    assert_eq!(backed, 192 * 0x1000, "30% of the pages are captured");
    assert_allowance_spares_backed_code("dump 30%", &image, &roots);
}

/// The file of an image with a zero-fill executable section of `fill`
/// bytes at `fill_rva` (raw data 0x200 zero bytes, its VirtualSize
/// patched) and a backed one of `code` (`(name, rva, bytes)`), in the
/// order given, then data and a relocation directory.
fn fill_and_code_image(sections: [(&str, u32, Option<u32>, Vec<u8>); 2]) -> PeImage {
    let end = sections
        .iter()
        .map(|(_, rva, fill, bytes)| rva + fill.unwrap_or(bytes.len() as u32))
        .max()
        .expect("sections")
        .next_multiple_of(0x1000);
    let rel = [0, 0, 0, 0, 12, 0, 0, 0, 0, 0x30, 0, 0];
    let mut rel = rel.to_vec();
    rel[..4].copy_from_slice(&end.to_le_bytes());
    let mut file = test_image::build_file(
        false,
        &[
            (
                sections[0].0,
                sections[0].1,
                test_image::CODE,
                sections[0].3.clone(),
            ),
            (
                sections[1].0,
                sections[1].1,
                test_image::CODE,
                sections[1].3.clone(),
            ),
            (".rdata", end, test_image::RDATA, vec![0; 4]),
            (".reloc", end + 0x1000, test_image::RDATA, rel),
        ],
        &[(5, end + 0x1000, 12)],
        0x1000,
    );
    for (i, (_, _, fill, _)) in sections.iter().enumerate() {
        if let Some(size) = fill {
            let header = test_image::OPTIONAL_HEADER + 0xE0 + 40 * i;
            file[header + 8..header + 12].copy_from_slice(&size.to_le_bytes());
        }
    }
    PeImage::load(&file).expect("the image loads")
}

/// A nop slide of `len` bytes at `rva` ending in `ret`, whose first bytes
/// call `targets`, each a five-byte call.
fn calling_slide(rva: u32, len: u32, targets: &[u32]) -> Vec<u8> {
    let mut code = vec![0x90u8; len as usize];
    code[len as usize - 1] = 0xc3;
    for (n, &target) in targets.iter().enumerate() {
        let at = rva + 5 * n as u32;
        let i = 5 * n;
        code[i] = 0xe8;
        code[i + 1..i + 5].copy_from_slice(&target.wrapping_sub(at + 5).to_le_bytes());
    }
    code
}

/// A packed shape (UPX): the unpacked section is zero fill holding the
/// roots (as its entry and exports would be), the stub section the backed
/// code, a slide its entry walks whole.
#[test]
fn a_packed_image_with_roots_in_zero_fill_keeps_its_backed_decisions() {
    let stub = 0x8_1000;
    let image = fill_and_code_image([
        ("UPX0", 0x1000, Some(0x8_0000), vec![0; 0x200]),
        (
            "UPX1",
            stub,
            None,
            calling_slide(stub, 0x2_0000, &[stub + 0x100, stub + 0x1_0000]),
        ),
    ]);
    let mut roots: BTreeSet<u32> = (0..8).map(|n| 0x1000 + n * 0x1_0000).collect();
    roots.insert(stub);
    assert_allowance_spares_backed_code("packed", &image, &roots);
}

/// A debug shape: incremental-link thunks in `.text` jump into `.textbss`,
/// zero fill an edit-and-continue build declares, which holds the roots.
#[test]
fn a_debug_image_with_roots_in_textbss_keeps_its_backed_decisions() {
    let text = 0x10_1000;
    // The thunks sit at the slide's end, so the entry's walk decodes it
    // all; one function follows the slide.
    let ilt = text + 0x3_0000 - 0x20;
    let function = text + 0x3_0000;
    let mut code = vec![0xcc; 0x4_0000];
    code[..0x3_0000].copy_from_slice(&calling_slide(text, 0x3_0000, &[ilt, ilt + 5, function]));
    code[0x3_0000] = 0xc3;
    for (n, target) in [0x2_1000u32, 0x4_1000].into_iter().enumerate() {
        let at = ilt + 5 * n as u32;
        let i = (at - text) as usize;
        code[i] = 0xe9;
        code[i + 1..i + 5].copy_from_slice(&target.wrapping_sub(at + 5).to_le_bytes());
    }
    let image = fill_and_code_image([
        (".textbss", 0x1000, Some(0x10_0000), vec![0; 0x200]),
        (".text", text, None, code),
    ]);
    let mut roots: BTreeSet<u32> = (0..8).map(|n| 0x1000 + n * 0x2_0000).collect();
    roots.insert(text);
    assert_allowance_spares_backed_code(".textbss", &image, &roots);
}

/// C1 finding 6: table roots' entries go through the allowance. With more
/// roots in zero fill than it allows, the cut comes while they are admitted
/// (no round runs), and the cache holds no more unbacked entries than the
/// limit the message shows.
#[test]
fn table_root_entries_are_held_to_the_allowance() {
    let (image, _) = zero_fill_image(8 << 20);
    // Two bytes apart, so the entries, not the pages, reach their limit.
    let roots: BTreeSet<u32> = (0..70_000).map(|n| 0x2000 + 2 * n).collect();
    let mut budget = Budget::for_image(&image);
    let work = Rc::new(Work::for_image(&image, budget.byte_limit));
    let limit = work.cache_entry_limit;
    assert!(
        roots.len() > limit,
        "{} roots, {limit} allowed",
        roots.len()
    );
    let (out, trace) = validation::capture(|| {
        discover_with_work(
            &image,
            &roots,
            &mut budget,
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        )
    });
    assert!(trace.is_empty(), "a round ran after the cut");
    assert!(work.cache_entry_cut.get() && work.cut.get());
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains(&format!(
            "unbacked entries {limit}/{limit}, cut=true, unbacked pages {}/{}, cut=false; decode cache holds {} entries",
            work.unbacked_pages.get(),
            work.cache_page_limit,
            // The first 256 roots lie in the section's 512 backed bytes.
            limit + 256
        )),
        "{summary}"
    );
}

/// C1 part 2: pushed past a lowered ceiling, the counted sum is a local
/// named cut, and the decisions completed before it stand: a call chain
/// whose third round must hold more than the first two did.
#[test]
fn the_retained_bytes_ceiling_is_a_local_named_cut() {
    let cut_checks = validation::s3::cut_checks();
    let mut f = Fixture::new();
    for (at, target) in [(0x1000, 0x1100), (0x1100, 0x1200), (0x1200, 0x1300)] {
        f.branch(at, 0xe8, target);
        f.put(at + 5, &[0xc3]);
    }
    f.put(0x1300, &[0xc3]);
    let image = f.image(true);
    let roots = BTreeSet::from([0x1000]);
    let run = |work: &Rc<Work>| {
        validation::capture(|| {
            discover_with_work(
                &image,
                &roots,
                &mut Budget::for_image(&image),
                &Checkpoint::never(),
                false,
                work.clone(),
                0,
            )
        })
    };
    let (clean, trace) = run(&Rc::new(Work::new()));
    assert_eq!(accepted(&clean), BTreeSet::from([0x1100, 0x1200, 0x1300]));
    // The peak through round 2: a growth's copy or a sync's staging may
    // hold more than the boundary does (C1b part 2).
    let limit = trace[1].peak;
    assert!(trace[1].peak >= trace[1].held);
    let work = Rc::new(Work {
        held_limit: limit,
        ..Work::new()
    });
    let (out, cut) = run(&work);
    assert!(work.held_cut.get() && work.cut.get());
    assert_eq!(cut.last().map(|t| t.round), Some(3), "cut in round 3");
    assert!(work.held_peak.get() <= limit);
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains(&format!(
            "MAX_X86_RETAINED_BYTES={limit}: peak {}, cut=true",
            work.held_peak.get()
        )),
        "{summary}"
    );
    assert!(summary.contains("local cut=true"));
    assert!(out.usage.bounds["retained_bytes"].bound);
    // Round 2 settled 0x1100 as the clean run did; 0x1200, first walked in
    // the cut round, is not judged.
    assert_eq!(accepted(&out), BTreeSet::from([0x1100]));
    assert_eq!(reason(&out, 0x1200), Some(Reason::NotJudged));
    assert!(validation::s3::cut_checks() > cut_checks);
}

/// C1 part 2: the containment index's term is its current value. A newly
/// accepted non-call node (here in no owner's runs) refreshes no owner's
/// geometry: the term grows only by the owner-run index it makes once
/// (X86-H9; before, a full rebuild replaced the term with the same
/// geometry's same bytes). An unchanged sync adds nothing; a refresh that
/// does touch an owner adds its new geometry and keeps the old counted
/// (`Relations::refreshed`); a released index counts nothing.
#[test]
fn the_relation_term_is_the_current_index_not_a_running_total() {
    let checkpoint = Checkpoint::never();
    let work = Rc::new(Work::new());
    let mut nodes = BTreeMap::new();
    let mut bodies = BTreeMap::new();
    for n in 0..4u32 {
        let at = 0x10_0000 + 0x100 * n;
        nodes.insert(
            at,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        );
        let mut body = Body::default();
        body.cover(at, at + 8, false, false);
        for k in 0..4 {
            body.code.starts.push(at + 2 * k);
            body.code.flags.push(0x12);
            body.strong.starts.push(at + 2 * k);
            body.strong.flags.push(0x12);
        }
        bodies.insert(at, body);
    }
    let relations = |work: &Work| work.held[Held::Relations as usize].get();
    let mut graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
    let first = relations(&work);
    assert!(first > 0);
    nodes.insert(
        0x80_0000,
        Node {
            accepted: true,
            ..Node::default()
        },
    );
    graph.sync(&nodes, &bodies);
    assert_eq!(graph.rebuilds(), 1);
    assert_eq!(
        relations(&work),
        first + 4 * SPAN_BYTES,
        "the owner-run index, one row per body run, and nothing else"
    );
    graph.sync(&nodes, &bodies);
    assert_eq!(
        relations(&work),
        first + 4 * SPAN_BYTES,
        "an unchanged sync adds nothing"
    );
    assert_eq!(
        work.held_total.get(),
        work.held.iter().map(Cell::get).sum::<u64>()
    );
    graph.release();
    assert_eq!(relations(&work), 0, "a released index holds nothing");
}

/// C1 part 2: the relocation bitset answers every RVA, and lists the sites
/// in order, as the ordered set of the same sites did, the sites in zero
/// fill included.
#[test]
fn the_relocation_bitset_answers_as_the_ordered_set() {
    // 0x200 raw bytes of code of 0x1000 declared; sites in the raw bytes,
    // in the fill, in the data and on its last byte.
    let mut f = Fixture::new();
    f.code.truncate(0x200);
    let sites = [
        0x1000u32, 0x1003, 0x1041, 0x11ff, 0x1400, 0x1ffc, 0x3010, 0x3fff,
    ];
    f.reloc = sites.iter().copied().collect();
    let mut file = f.file(true);
    let header = test_image::OPTIONAL_HEADER + 0xE0;
    file[header + 8..header + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    let image = PeImage::load(&file).expect("loads");
    let checkpoint = Checkpoint::never();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut bits = Sites::over(&image, &checkpoint);
    let (blocks, _) = relocation_blocks(&image).expect("blocks");
    bits.fill(blocks, &mut stride);
    let set: BTreeSet<u32> = f.reloc.clone();
    for at in 0..0x5000 {
        assert_eq!(bits.contains(&at), set.contains(&at), "{at:#x}");
    }
    let mut listed = Vec::new();
    let mut from = Some(0);
    while let Some(site) = from.and_then(|from| bits.next_from(from)) {
        listed.push(site);
        from = site.checked_add(1);
    }
    assert_eq!(listed, set.iter().copied().collect::<Vec<_>>());
    assert!(!bits.outside.is_empty(), "a site lies in the fill");
    assert_eq!(bits.count, set.len() as u64);
}

/// C1 finding 7: a moved image's relocation patch words over zero fill are
/// not backed bytes; the section's raw data is.
#[test]
fn patch_words_over_zero_fill_are_not_backed_bytes() {
    // 0x200 raw bytes of code and 0x1000 declared; four HIGHLOW sites in
    // the fill, each a zero word the move rewrites.
    let mut rel = vec![0x00, 0x10, 0, 0, 16, 0, 0, 0];
    for site in [0x400u16, 0x500, 0x600, 0x700] {
        rel.extend((0x3000 | site).to_le_bytes());
    }
    let mut file = test_image::build_file(
        false,
        &[
            (".text", 0x1000, test_image::CODE, vec![0xc3; 0x200]),
            (".rdata", 0x2000, test_image::RDATA, vec![0; 4]),
            (".reloc", 0x3000, test_image::RDATA, rel),
        ],
        &[(5, 0x3000, 16)],
        0x1000,
    );
    let header = test_image::OPTIONAL_HEADER + 0xE0;
    file[header + 8..header + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    let moved = PeImage::load_at(&file, 0x2000_0000).expect("the moved image loads");
    assert!(moved.image().patch_count() >= 4, "the move wrote the fill");
    let present: usize = moved
        .image()
        .runs(0x1000..0x2000)
        .map(|(_, bytes)| bytes.len())
        .sum();
    assert!(present >= 0x200 + 4 * 8, "{present}");
    assert_eq!(Backed::of(&moved).bytes, 0x200);
    assert_eq!(Backed::of(&PeImage::load(&file).unwrap()).bytes, 0x200);
}

/// C1c part 3: the relocation blocks are admitted, by a bound read from the
/// directory's size, before any of them is read. A ceiling below that bound
/// plus the sites and bits reads none and holds nothing for them; an
/// admission that left the read out would fit under it. C1d part 3: that
/// the read is never made is seen, not inferred: the relocation walks this
/// thread makes are counted (`pe_relocations::WALKS`), and a read made
/// before the admission and dropped on its refusal is one walk. C1d part 4:
/// a refused read is not an absent directory. The cut is the stated cause
/// (PE0370); no `NoRelocations` is reported.
#[test]
fn the_relocation_read_is_admitted_before_it_is_made() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.reloc
        .extend((0..1000u32).flat_map(|n| [0x1000 + 4 * n, 0x3000 + 4 * n]));
    let image = f.image(true);
    let directory = image.data_directory(5).map_or(0, |(_, size)| size);
    let bound = relocation_read_bound(directory);
    let run = |work: Work| {
        let work = Rc::new(work);
        let walks = crate::pe_relocations::WALKS.with(Cell::get);
        let out = discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        );
        let walks = crate::pe_relocations::WALKS.with(Cell::get) - walks;
        (work, out, walks)
    };
    let relocations = |work: &Work| work.held[Held::Relocations as usize].get();
    let (full, _, walks) = run(Work::new());
    assert!(relocations(&full) > 0, "the sites are held");
    assert!(!full.held_cut.get());
    assert_eq!(walks, 1, "the admitted read is made once");
    let (refused, out, walks) = run(Work {
        held_limit: bound,
        ..Work::new()
    });
    assert!(refused.held_cut.get(), "the read bound {bound} is refused");
    assert_eq!(relocations(&refused), 0, "nothing is held for the sites");
    assert_eq!(walks, 0, "the refused read was made");
    assert!(
        out.diagnostics
            .by_code(diagnostics::X86_DISCOVERY_NO_RELOCATIONS)
            .is_empty(),
        "a refused read is reported as an absent directory"
    );
    assert!(
        out.candidates
            .iter()
            .all(|c| c.reason != Reason::NoRelocations),
        "a candidate is said to have no relocations"
    );
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains(&format!(
            "MAX_X86_RETAINED_BYTES={bound}: peak {}, cut=true",
            refused.held_peak.get()
        )),
        "{summary}"
    );
}

/// C1c part 3: a scope anchor row is charged to the ceiling once per
/// instruction (`SCOPE_ANCHOR_BYTES`), in the EH caches' share of
/// `Held::Dispatch`: 400 more anchoring `push imm32` instructions hold at
/// least 400 rows more than none.
#[test]
fn every_scope_anchor_row_is_charged() {
    const PUSHES: u32 = 400;
    let dispatch = |pushes: u32| {
        let mut f = Fixture::new();
        f.put(0x1000, &[0xc3]);
        for n in 0..pushes {
            f.push(0x1100 + 5 * n, 0x3000);
        }
        let image = f.image(true);
        let work = Rc::new(Work::new());
        let (_, trace) = validation::capture(|| {
            discover_with_work(
                &image,
                &BTreeSet::from([0x1000]),
                &mut Budget::for_image(&image),
                &Checkpoint::never(),
                false,
                work.clone(),
                0,
            )
        });
        assert!(!trace.is_empty(), "a round boundary was checked");
        work.held[Held::Dispatch as usize].get()
    };
    let (none, some) = (dispatch(0), dispatch(PUSHES));
    assert!(
        some >= none + u64::from(PUSHES) * SCOPE_ANCHOR_BYTES,
        "{PUSHES} anchors hold {some} bytes of dispatch, none {none}"
    );
}

/// S3-V lever 6, review follow-up: walks of 512 rows (the stable sort's
/// longest, `STACK_SORTED_ROWS`) and 513 (the unstable sort's shortest) keep
/// the same rows, each one per instruction in address order. The walk pushes
/// two ascending runs out of order (a jump to a high block that jumps back),
/// so either sort has to reorder them.
#[test]
fn walks_either_side_of_the_stable_sort_bound_keep_the_same_rows() {
    assert_eq!(STACK_SORTED_ROWS, 512);
    for rows in [STACK_SORTED_ROWS, STACK_SORTED_ROWS + 1] {
        let mut f = Fixture::new();
        let high = 0x1400u32;
        let (low_nops, high_nops) = (rows as u32 - 203, 200u32);
        f.branch(0x1000, 0xe9, high);
        f.put(0x1005, &vec![0x90; low_nops as usize]);
        f.put(0x1005 + low_nops, &[0xc3]);
        f.put(high, &vec![0x90; high_nops as usize]);
        f.branch(high + high_nops, 0xe9, 0x1005);
        let mut expected = vec![(0x1000u32, 0x15u8)];
        expected.extend((0..=low_nops).map(|k| (0x1005 + k, 0x11)));
        expected.extend((0..high_nops).map(|k| (high + k, 0x11)));
        expected.push((high + high_nops, 0x15));
        assert_eq!(expected.len(), rows);
        let (_, trace) = validation::capture(|| f.run(&[0x1000]));
        let last = trace.last().expect("rounds");
        assert_eq!(last.rows[&0x1000], expected, "{rows} rows");
        compare_lab(&f, &[0x1000], None, 0);
    }
}

/// S3-V lever 2: the word reads answer what the bit loops they replaced
/// answered, over runs with unaligned and touching edges, for every window
/// start and width a walk asks.
#[test]
fn relocation_windows_read_by_word_answer_the_bit_loops() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    // Runs with gaps, an unaligned start, a run of fewer than 64 bytes and
    // two touching runs.
    let chunks = vec![
        (0x1003, 0x10f0),
        (0x1100, 0x1137),
        (0x1137, 0x1400),
        (0x1500, 0x1600),
    ];
    let mut bits = Bits::new(chunks.clone());
    let mut set = BTreeSet::new();
    for &(lo, hi) in &chunks {
        for at in lo..hi {
            if next() % 5 == 0 {
                bits.set(at);
                set.insert(at);
            }
        }
    }
    for lo in 0x0fc0..0x1640u32 {
        let expected: u64 = (0..64)
            .filter(|&k| set.contains(&(lo + k)))
            .map(|k| 1u64 << k)
            .sum();
        assert_eq!(bits.window64(lo), expected, "window64 {lo:#x}");
    }
    let mut decoded = cache::Decoded::default();
    for at in [0x1003u32, 0x1100, 0x1200, 0x1300, 0x1500] {
        let _ = decoded.id(at);
        let page = at >> 8 << 8;
        for lo in page..page + 256 {
            // Review S3-V: the empty window and the 32-byte one, the most a
            // cached window holds, beside every width a walk asks (1..=18).
            for width in 0..=32u32 {
                let hi = lo + width;
                let expected: u32 = (lo..hi)
                    .filter(|at| set.contains(at))
                    .map(|at| 1u32 << (at - lo))
                    .sum();
                let got = decoded.reloc_window(lo, hi, &bits);
                if (hi - 1) >> 8 == at >> 8 {
                    assert_eq!(got, Some(expected), "reloc_window {lo:#x}..{hi:#x}");
                } else {
                    assert_eq!(got, None, "a window off the page {lo:#x}..{hi:#x}");
                }
                assert_eq!(bits.relocation_window(lo, hi), expected, "{lo:#x}..{hi:#x}");
            }
        }
    }
    // Review S3-V: every count from the empty span to a whole word, at
    // aligned, unaligned and past-the-end starts, then random ones.
    let words = [next(), next(), next()];
    let span = |start: usize, count: usize| -> u64 {
        (0..count)
            .filter(|&k| {
                let b = start + k;
                b < 192 && words[b / 64] & (1 << (b % 64)) != 0
            })
            .map(|k| 1u64 << k)
            .sum()
    };
    for start in [
        0usize, 1, 63, 64, 65, 127, 128, 129, 150, 191, 192, 200, 256,
    ] {
        for count in 0..=64usize {
            assert_eq!(
                bit_span(&words, start, count),
                span(start, count),
                "{start} {count}"
            );
        }
    }
    assert_eq!(bit_span(&words, 17, 0), 0, "an empty span");
    assert_eq!(bit_span(&words, 64, 64), words[1], "a whole aligned word");
    for n in 0..200 {
        let start = (next() % 192) as usize;
        let count = (next() % 65) as usize;
        assert_eq!(
            bit_span(&words, start, count),
            span(start, count),
            "{n}: {start} {count}"
        );
    }
    // Review S3-V: runs at the top of the RVA space, where `window64`'s end
    // saturates at `u32::MAX`, against the same bit-by-bit oracle.
    let top = vec![(u32::MAX - 200, u32::MAX - 130), (u32::MAX - 100, u32::MAX)];
    let mut bits = Bits::new(top.clone());
    let mut set = BTreeSet::new();
    for &(lo, hi) in &top {
        for at in lo..hi {
            if next() % 3 == 0 {
                bits.set(at);
                set.insert(at);
            }
        }
    }
    bits.set(u32::MAX);
    assert!(!bits.get(u32::MAX), "no run holds u32::MAX itself");
    for lo in (u32::MAX - 260)..=u32::MAX {
        let expected: u64 = (0..64u32)
            .filter_map(|k| lo.checked_add(k))
            .filter(|at| set.contains(at))
            .map(|at| 1u64 << (at - lo))
            .sum();
        assert_eq!(bits.window64(lo), expected, "window64 {lo:#x}");
    }
    assert_eq!(
        bits.window64(u32::MAX - 10),
        (0..10u32)
            .filter(|k| set.contains(&(u32::MAX - 10 + k)))
            .map(|k| 1u64 << k)
            .sum::<u64>(),
        "window64(u32::MAX - 10) reads only the ten sites below u32::MAX"
    );
    for lo in (u32::MAX - 260)..(u32::MAX - 32) {
        for width in 0..=32u32 {
            let hi = lo + width;
            let expected: u32 = (lo..hi)
                .filter(|at| set.contains(at))
                .map(|at| 1u32 << (at - lo))
                .sum();
            assert_eq!(bits.relocation_window(lo, hi), expected, "{lo:#x}..{hi:#x}");
        }
    }
    // The cached page at the top of the RVA space, filled by `window64` reads
    // that saturate, for every window up to 32 bytes that stays on it.
    let mut decoded = cache::Decoded::default();
    let _ = decoded.id(u32::MAX - 50);
    for lo in 0xffff_ff00..(u32::MAX - 32) {
        for width in 1..=32u32 {
            let hi = lo + width;
            let expected: u32 = (lo..hi)
                .filter(|at| set.contains(at))
                .map(|at| 1u32 << (at - lo))
                .sum();
            assert_eq!(
                decoded.reloc_window(lo, hi, &bits),
                Some(expected),
                "top page {lo:#x}..{hi:#x}"
            );
        }
    }
}

mod synthetic;

#[test]
fn s3_relocation_cursor_polls_inside_an_empty_tail() {
    let sites = Sites {
        stretches: vec![(0, 6_400_000, 0)],
        words: vec![0; 100_000],
        outside: vec![],
        count: 0,
    };
    let f = Fixture::new();
    let image = f.image(true);
    let probe = cancelling_after(1);
    let checkpoint = Checkpoint::new(Some(&probe));
    let mut iter = sources::RelocatedPointers::new(&image, &sites, &[], &[], &checkpoint);
    assert_eq!(iter.next(), None);
    assert!(
        checkpoint.was_cancelled(),
        "the empty bitmap scan must ask the probe"
    );
}

#[test]
fn s3_consumed_relocated_root_is_withdrawn() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xff, 0x24, 0x85]);
    f.ptr(0x1003, 0x3100);
    f.ptr(0x3100, 0x1200);
    f.put(0x1200, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert!(!accepted(&out).contains(&0x1200));
    assert_eq!(reason(&out, 0x1200), Some(Reason::Data));
}

#[test]
fn s3_cxx_slot_refuses_only_its_own_root_and_forwarding() {
    let mut f = Fixture::cxx();
    f.branch(0x1400, 0xe9, 0x1600);
    f.put(0x1600, &[0xc3]);
    let out = f.run(&[0x1000, 0x1100]);
    assert_eq!(
        reason(&out, 0x1400),
        Some(Reason::ScopeFunclet { owner: 0x3000 })
    );
    assert_eq!(
        reason(&out, 0x1600),
        Some(Reason::ProposerDemoted { proposer: 0x1400 })
    );
    f.ptr(0x3100, 0x1600);
    assert_eq!(
        reason(&f.run(&[0x1000, 0x1100]), 0x1600),
        Some(Reason::InsideBody { owner: 0x1100 })
    );
    f.branch(0x1000, 0xe8, 0x1600);
    f.put(0x1005, &[0xc3]);
    let independent = f.run(&[0x1000, 0x1100]);
    assert!(accepted(&independent).contains(&0x1600));
    assert!(
        independent
            .accepted
            .contains(&(0x1600, Evidence::RelocatedPointer { site: 0x3100 }))
    );
    assert!(
        !independent
            .accepted
            .iter()
            .any(|(at, e)| *at == 0x1600 && matches!(e, Evidence::JumpThunkTarget { .. }))
    );
}

#[test]
fn s3_relocated_root_publishes_its_slot_evidence() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    f.ptr(0x3104, 0x1200);
    let map = FunctionMap::of(&f.image(true), None);
    let function = map.function_starting_at(0x1200).unwrap();
    assert!(
        function
            .evidence
            .contains(&Evidence::RelocatedPointer { site: 0x3100 })
    );
    assert!(
        function
            .evidence
            .contains(&Evidence::RelocatedPointer { site: 0x3104 })
    );
    assert!(
        !function
            .evidence
            .iter()
            .any(|e| matches!(e, Evidence::DirectCall { .. }))
    );
}

#[test]
fn s3_a_tail_owned_non_call_root_is_contained() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe9, 0x1200);
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    let image = f.image(true);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let expected = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(
        expected.refused.get(&0x1200),
        Some(&oracle::Reason::InsideBody(0x1000))
    );
    assert_eq!(
        reason(&f.run(&[0x1000]), 0x1200),
        Some(Reason::InsideBody { owner: 0x1000 })
    );
}

#[test]
fn s3_withdrawing_the_last_root_retracts_a_supported_cycle() {
    let mut nodes = Nodes::default();
    for at in [0x1200, 0x1600] {
        nodes.insert(
            at,
            Node {
                accepted: true,
                ..Node::default()
            },
        );
    }
    nodes.order();
    let edges = [
        Proposal {
            owner_id: 0,
            target_id: 1,
            status: 0,
            call_like: true,
            ..Proposal::default()
        },
        Proposal {
            owner_id: 1,
            target_id: 0,
            status: 0,
            call_like: true,
            ..Proposal::default()
        },
    ];
    let checkpoint = Checkpoint::never();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut support = Support::default();
    assert!(support.sync(&edges, &nodes, &mut stride, &BTreeSet::new()));
    support.set_root(0, true, None);
    let mut examples = BTreeSet::new();
    assert_eq!(support.apply(&mut nodes, &mut examples, &mut stride), 0);
    assert_eq!(support.apply(&mut nodes, &mut examples, &mut stride), 0);
    assert!(support.sync(&edges, &nodes, &mut stride, &BTreeSet::new()));
    support.set_root(0, false, Some(Reason::Data));
    assert_eq!(support.apply(&mut nodes, &mut examples, &mut stride), 2);
    assert!(!nodes.by_id(0).accepted && !nodes.by_id(1).accepted);
}

/// Until X86-H9 a root reached before its table's dispatch was accepted in
/// the first round and withdrawn as `Data` when a later walk read the table
/// (the frozen laboratory and `fin-tail`: the flip kept its source,
/// `sources_mask` 2). Since X86-H9 (`h9-pre`) the table is read before the
/// first round: the label is `Data` from the first judgement, is never
/// accepted, and no walk is spent on it; the shadow holds every round to the
/// revision.
#[test]
fn s3_a_dispatch_table_refuses_its_label_before_any_round_accepts_it() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.put(0x1100, &[0xff, 0x24, 0x85]);
    f.ptr(0x1103, 0x3100);
    f.ptr(0x3100, 0x1200);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let lab = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    let flips: Vec<_> = lab
        .round_state
        .iter()
        .flat_map(|r| r["flips"].as_array().unwrap())
        .filter(|n| n["rva"] == 0x1200)
        .collect();
    assert!(!flips.is_empty());
    assert!(flips.iter().all(|n| n["new"]["accepted"] == false));
    assert_eq!(flips.last().unwrap()["new"]["reason"], "Data");
    let (out, rounds) = validation::capture(|| f.run(&[0x1000]));
    assert!(rounds.iter().all(|r| !r.nodes[&0x1200].accepted));
    assert_eq!(reason(&out, 0x1200), Some(Reason::Data));
    assert!(!accepted(&out).contains(&0x1200));
}

/// X86-H9 review: a dispatch the pre-read's `FF 24` pattern does not name
/// is still read by the walk that reaches it (here `jmp far [disp32 +
/// index*4]`, `FF 2C`, which the walk's indirect-branch arm takes as the
/// laboratory's does): its label, a relocated-pointer root, is accepted in
/// the first round and withdrawn as `Data` once the table is read, keeping
/// its last observed source, as before X86-H9.
#[test]
fn s3_a_later_dispatch_the_pre_read_misses_withdraws_an_already_reached_root() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.put(0x1100, &[0xff, 0x2c, 0x85]);
    f.ptr(0x1103, 0x3100);
    f.ptr(0x3100, 0x1200);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let lab = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    let last = lab
        .round_state
        .iter()
        .flat_map(|r| r["flips"].as_array().unwrap())
        .rev()
        .find(|n| n["rva"] == 0x1200)
        .unwrap();
    assert_eq!(last["new"]["reason"], "Data");
    assert_eq!(last["new"]["sources_mask"], 2);
    let (out, rounds) = validation::capture(|| f.run(&[0x1000]));
    assert!(rounds.first().unwrap().nodes[&0x1200].accepted);
    assert_eq!(reason(&out, 0x1200), Some(Reason::Data));
    assert!(!accepted(&out).contains(&0x1200));
    assert!(
        out.candidates
            .iter()
            .find(|c| c.start == 0x1200)
            .unwrap()
            .evidence
            .contains(&Evidence::RelocatedPointer { site: 0x3100 })
    );
}

/// X86-H9 review: the pre-read is held to the dispatch-slot bound like the
/// walk's read: a table of eight slots against a bound of three is the named
/// local cut (PE0370), before any round, so nothing is walked or judged.
#[test]
fn x86_h9_the_pre_read_is_cut_by_the_dispatch_slot_bound_before_any_round() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x3000);
    for n in 0..8 {
        f.ptr(0x3000 + n * 4, 0x1400);
    }
    f.put(0x1400, &[0xc3]);
    let image = f.image(true);
    let work = Rc::new(Work {
        slot_limit: 3,
        ..Work::new()
    });
    let out = discover_with_work(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(work.slot_cut.get() && work.cut.get());
    assert_eq!(out.usage.bounds["promotion_rounds"].used, 0);
    assert!(out.usage.bounds["dispatch_slot_reads"].bound);
    assert_eq!(accepted(&out), BTreeSet::new());
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains("dispatch slot reads 3/3, cut=true"),
        "{summary}"
    );
    assert!(summary.contains("local cut=true"));
}

/// X86-H9 review: an owner refreshed by a non-call change answers with its
/// current ranges, though `spans` still holds its old ones: `x` stays a
/// discovery and flips between non-call and call, so `incoming(x)` reads the
/// refreshed owner's stale span every time; and an owner refreshed while it
/// is a tombstone answers as a fresh index's once it is reactivated.
#[test]
fn x86_h9_a_refreshed_owner_answers_with_its_current_ranges() {
    let checkpoint = Checkpoint::never();
    let work = Rc::new(Work::new());
    let x = 0x10_0400;
    let (a, b) = (0x10_0000, 0x10_0200);
    let mut nodes = BTreeMap::new();
    let mut bodies = BTreeMap::new();
    for owner in [a, b] {
        nodes.insert(
            owner,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        );
        let mut body = Body::default();
        body.cover(owner, x, false, false);
        for at in (owner..x).step_by(4) {
            body.code.starts.push(at);
            body.code.flags.push(0x14);
            body.strong.starts.push(at);
            body.strong.flags.push(0x14);
        }
        // Each owner reaches `x` on a weak path only.
        body.cover(x, x + 4, false, true);
        body.code.starts.push(x);
        body.code.flags.push(0x24);
        bodies.insert(owner, body);
    }
    nodes.insert(
        x,
        Node {
            accepted: true,
            ..Node::default()
        },
    );
    let mut graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
    let check = |graph: &Relations<'_, '_>, nodes: &BTreeMap<u32, Node>, step: &str| {
        let fresh = Relations::new(nodes, &bodies, Rc::new(Work::new()), &checkpoint);
        let live: BTreeSet<u32> = nodes
            .iter()
            .filter(|(_, n)| n.accepted)
            .map(|(&at, _)| at)
            .collect();
        assert_eq!(graph.keys(), fresh.keys(), "keys {step}");
        assert_eq!(graph.counts(&live), fresh.counts(&live), "counts {step}");
        for at in [a, b, x] {
            assert_eq!(
                graph.targets(at),
                fresh.targets(at),
                "targets {at:x} {step}"
            );
            assert_eq!(
                graph.incoming(at),
                fresh.incoming(at),
                "incoming {at:x} {step}"
            );
            assert_eq!(
                graph.incoming_from(at, &live),
                fresh.incoming_from(at, &live),
                "incoming_from {at:x} {step}"
            );
            for owner in [a, b] {
                assert_eq!(
                    graph.cause(owner, at),
                    fresh.cause(owner, at),
                    "cause {step}"
                );
            }
        }
        fresh.release();
    };
    check(&graph, &nodes, "start");
    assert_eq!(
        graph.incoming(x),
        vec![a, b],
        "x is inside both while a non-call"
    );
    for step in 0..6 {
        let n = nodes.get_mut(&x).unwrap();
        n.call = step % 2 == 0;
        if step == 2 {
            // `b` is a tombstone while `x` changes, and comes back after.
            nodes.get_mut(&b).unwrap().accepted = false;
        }
        if step == 4 {
            nodes.get_mut(&b).unwrap().accepted = true;
        }
        graph.sync(&nodes, &bodies);
        assert!(!work.cut.get());
        check(&graph, &nodes, &format!("step {step}"));
    }
    assert!(graph.rebuilds() >= 6);
    // Review: the tombstone's own refresh, alone. `b` is a tombstone while
    // `x` changes; it comes back in a sync where `x` does not change, so only
    // a refresh made while it was inactive can give it its current ranges.
    nodes.get_mut(&b).unwrap().accepted = false;
    graph.sync(&nodes, &bodies);
    check(&graph, &nodes, "b retired");
    let n = nodes.get_mut(&x).unwrap();
    n.call = !n.call;
    graph.sync(&nodes, &bodies);
    check(&graph, &nodes, "x changed while b is retired");
    nodes.get_mut(&b).unwrap().accepted = true;
    graph.sync(&nodes, &bodies);
    assert!(!work.cut.get());
    check(&graph, &nodes, "b reactivated, x unchanged");
    graph.release();
}

#[test]
fn s3_loader_written_slots_are_not_root_sources() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    for (at, value) in [
        (0x3d00, 0x3d80),
        (0x3d0c, 0x3d50),
        (0x3d10, 0x3da0),
        (0x3d80, 0x8000_0001),
    ] {
        f.word(at, value);
    }
    f.data[0xd50..0xd5d].copy_from_slice(b"kernel32.dll\0");
    f.ptr(0x3da0, 0x1200);
    let out = f.run(&[0x1000]);
    assert!(!accepted(&out).contains(&0x1200));
    assert!(reason(&out, 0x1200).is_none());
}

#[test]
fn s3_metadata_data_excludes_a_relocated_target() {
    use crate::function_map::{DataKind, DataSymbol, NameSource};
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    let image = f.image(true);
    let metadata = [DataSymbol {
        start: 0x1200,
        extent: Some(0x1200..0x1201),
        name: "data".into(),
        source: NameSource::Address,
        kind: DataKind::ExportedData,
    }];
    let out = discover_metadata(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        &metadata,
        false,
    );
    assert!(!accepted(&out).contains(&0x1200));
    assert!(reason(&out, 0x1200).is_none());
}

#[test]
fn s3_a_non_code_cf_entry_still_restricts_pointer_roots() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    f.word(0x3c00, 0x60);
    f.ptr(0x3c50, 0x3b00);
    f.word(0x3c54, 1);
    f.word(0x3c58, 0x400);
    f.word(0x3b00, 0x3000);
    let mut file = f.file(true);
    let slot = 0x58 + 0x60 + 10 * 8;
    file[slot..slot + 4].copy_from_slice(&0x3c00u32.to_le_bytes());
    file[slot + 4..slot + 8].copy_from_slice(&0x60u32.to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let cf = crate::pe_load_config::read_guard_table(
        &image,
        crate::pe_load_config::GuardTable::CfFunction,
    )
    .unwrap();
    assert_eq!(cf.len(), 1);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let frozen = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(
        frozen.refused.get(&0x1200),
        Some(&oracle::Reason::NotInGuardTable)
    );
    let map = FunctionMap::of(&image, None);
    assert!(map.function_starting_at(0x1200).is_none());
    assert!(
        map.candidates()
            .iter()
            .any(|c| c.start == 0x1200 && c.reason == Reason::NotInGuardTable)
    );
}

fn s3_guard_image(f: &mut Fixture) -> PeImage {
    f.word(0x3c00, 0x60);
    f.ptr(0x3c50, 0x3b00);
    f.word(0x3c54, 1);
    f.word(0x3c58, 0x400);
    f.word(0x3b00, 0x3000);
    let mut file = f.file(true);
    let slot = 0x58 + 0x60 + 10 * 8;
    file[slot..slot + 4].copy_from_slice(&0x3c00u32.to_le_bytes());
    file[slot + 4..slot + 8].copy_from_slice(&0x60u32.to_le_bytes());
    PeImage::load(&file).unwrap()
}

#[test]
fn s3_review_r9_invalidates_immediates_and_their_forwarded_destinations() {
    for forward in [false, true] {
        let mut f = Fixture::new();
        f.branch(0x1000, 0xe8, 0x1100);
        f.push(0x1005, 0x1300);
        f.put(0x100a, &[0xb8]);
        f.ptr(0x100c, 0x3000);
        f.put(0x1100, &[0xc3]);
        f.put(0x1300, &[0xc3]);
        if forward {
            f.branch(0x1300, 0xe9, 0x1400);
        }
        f.put(0x1400, &[0xc3]);
        let target = if forward { 0x1400 } else { 0x1300 };
        let image = f.image(true);
        let variant = oracle::variants()
            .into_iter()
            .find(|v| v.name == "nocf-k")
            .unwrap();
        let expected =
            oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
        assert_eq!(
            expected.refused.get(&target),
            Some(&oracle::Reason::BodyInconsistent(0x1006))
        );
        let out = f.run(&[0x1000]);
        assert_eq!(
            reason(&out, target),
            Some(Reason::BodyInconsistent { at: 0x1006 })
        );
        assert_eq!(out.rules.get(&target), Some(&"R9"));
        f.reloc.remove(&0x100c);
        f.put(0x100a, &[0xc3]);
        assert!(accepted(&f.run(&[0x1000])).contains(&target));
    }
}

/// X86-H9 (found on a C2 proxy by the h9-pre equality run): a forwarded
/// root, a jump-table slot naming a five-byte `jmp` thunk, stays admissible
/// whatever its slot, as the laboratory's `admissible` holds; but refused by
/// the CF guard its reason is the laboratory's first that applies, `Data`
/// for a consumed slot, not `NotInGuardTable`. The pre-read makes such a
/// slot consumed on a CF image whose switch no walk reaches.
#[test]
fn x86_h9_a_guard_refused_forwarded_root_at_a_table_slot_is_data() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x3100);
    f.ptr(0x3100, 0x1400);
    f.branch(0x1400, 0xe9, 0x1500);
    f.put(0x1500, &[0xc3]);
    let image = s3_guard_image(&mut f);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let expected = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(expected.refused.get(&0x1500), Some(&oracle::Reason::Data));
    let out = discover_metadata(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        &[],
        true,
    );
    assert_eq!(reason(&out, 0x1500), Some(Reason::Data));
    assert_eq!(out.rules.get(&0x1500), Some(&"R1"));
}

#[test]
fn s3_review_guard_refusal_tracks_a_demoted_owner() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    f.push(0x1100, 0x1300);
    f.put(0x1105, &[0x66; 15]);
    f.put(0x1300, &[0xc3]);
    let image = s3_guard_image(&mut f);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let expected = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(
        expected.refused.get(&0x1300),
        Some(&oracle::Reason::ProposerDemoted(0x1100))
    );
    let out = discover_metadata(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        &[],
        true,
    );
    assert_eq!(
        reason(&out, 0x1300),
        Some(Reason::ProposerDemoted { proposer: 0x1100 })
    );
}

/// X86-REVERSE-KEY: discovery on a CF image in one queue order. The strict
/// order also runs the S3 shadow (the laboratory, strict); both orders run
/// the in-library reference judgement every round.
fn guard_run(image: &PeImage, roots: &[u32], reverse: bool) -> Output {
    let mut work = Work::for_image(image, Budget::for_image(image).byte_limit);
    work.s3_shadow = !reverse;
    discover_with_metadata(
        image,
        &roots.iter().copied().collect(),
        &mut Budget::for_image(image),
        &Checkpoint::never(),
        reverse,
        Rc::new(work),
        0,
        &[],
        true,
    )
}

/// X86-REVERSE-KEY (the `/MERGE` CF proxies, SysWOW64 combase): a refused
/// candidate proposed by two owners walked in one round reports the proposal
/// of the lower owner, the one strict order appends first, in both queue
/// orders. The demoted lower owner names it `ProposerDemoted`; the accepted
/// higher one would name it `NotInGuardTable`.
#[test]
fn x86_reverse_key_a_refusal_with_two_proposers_in_one_round_is_order_independent() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.branch(0x1005, 0xe8, 0x1200);
    f.put(0x100a, &[0xc3]);
    f.push(0x1100, 0x1300);
    f.put(0x1105, &[0x66; 15]);
    f.push(0x1200, 0x1300);
    f.put(0x1205, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    let image = s3_guard_image(&mut f);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let expected = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(
        expected.refused.get(&0x1300),
        Some(&oracle::Reason::ProposerDemoted(0x1100))
    );
    let strict = guard_run(&image, &[0x1000], false);
    let reverse = guard_run(&image, &[0x1000], true);
    assert!(accepted(&strict).contains(&0x1200));
    assert!(!accepted(&strict).contains(&0x1100));
    for out in [&strict, &reverse] {
        assert_eq!(
            reason(out, 0x1300),
            Some(Reason::ProposerDemoted { proposer: 0x1100 })
        );
        assert_eq!(out.rules.get(&0x1300), Some(&"support/domain"));
    }
    assert_eq!(strict.accepted, reverse.accepted);
    assert_eq!(strict.candidates, reverse.candidates);
}

/// X86-REVERSE-KEY: the key's first part is the round. A higher owner walked
/// a round earlier keeps its proposal over a lower owner walked later, as
/// strict order appends it first; an owner-only key would not.
#[test]
fn x86_reverse_key_the_earlier_round_outranks_the_lower_owner() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1800);
    f.put(0x1005, &[0xc3]);
    f.push(0x1800, 0x1300);
    f.branch(0x1805, 0xe8, 0x1100);
    f.put(0x180a, &[0xc3]);
    f.push(0x1100, 0x1300);
    f.put(0x1105, &[0x66; 15]);
    f.put(0x1300, &[0xc3]);
    let image = s3_guard_image(&mut f);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let expected = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert_eq!(
        expected.refused.get(&0x1300),
        Some(&oracle::Reason::NotInGuardTable)
    );
    for reverse in [false, true] {
        let out = guard_run(&image, &[0x1000], reverse);
        assert!(accepted(&out).contains(&0x1800));
        assert!(!accepted(&out).contains(&0x1100));
        assert_eq!(reason(&out, 0x1300), Some(Reason::NotInGuardTable));
    }
}

#[test]
fn s3_review_containment_retains_only_first_support_pass_evidence() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.push(0x1100, 0x1600);
    f.branch(0x1105, 0xe9, 0x1600);
    f.put(0x1400, &[0x75, 0x1e]);
    f.branch(0x1402, 0xe8, 0x1600);
    f.put(0x1407, &[0xc3]);
    f.ptr(0x1420, 0x1800);
    f.put(0x1600, &[0xc3]);
    f.put(0x1800, &[0xc3]);
    let out = f.run(&[0x1000, 0x1100]);
    let candidate = out.candidates.iter().find(|c| c.start == 0x1600).unwrap();
    assert_eq!(candidate.reason, Reason::InsideBody { owner: 0x1100 });
    assert_eq!(
        candidate.evidence,
        vec![Evidence::CodeImmediate { site: 0x1101 }]
    );
}

#[test]
fn s3_review_origin_refusal_clears_early_owned_thunk_sources() {
    let mut f = Fixture::cxx();
    f.push(0x1000, 0x1400);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1400, 0xe9, 0x1600);
    f.put(0x1600, &[0xc3]);
    let image = s3_guard_image(&mut f);
    let out = discover_metadata(
        &image,
        &BTreeSet::from([0x1000, 0x1100]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        &[],
        true,
    );
    let candidate = out.candidates.iter().find(|c| c.start == 0x1400).unwrap();
    assert_eq!(candidate.reason, Reason::ScopeFunclet { owner: 0x3000 });
    assert!(candidate.evidence.is_empty(), "{:?}", candidate.evidence);
}

#[test]
fn s3_review_first_rejected_proposal_controls_the_reason() {
    for cut_first in [true, false] {
        let mut nodes = Nodes::default();
        nodes.insert(
            0x1000,
            Node {
                table: true,
                accepted: true,
                ..Node::default()
            },
        );
        nodes.insert(0x1300, Node::default());
        nodes.order();
        let cut = Proposal {
            owner_id: 0,
            target_id: 1,
            call_like: true,
            status: PROPOSAL_CUT,
            ..Proposal::default()
        };
        let guarded = Proposal {
            owner_id: 0,
            target_id: 1,
            guard: true,
            source: OwnedSource::CodeImmediate,
            ..Proposal::default()
        };
        let proposals = if cut_first {
            [cut, guarded]
        } else {
            [guarded, cut]
        };
        let checkpoint = Checkpoint::never();
        let mut support = Support::default();
        assert!(support.sync(
            &proposals,
            &nodes,
            &mut checkpoint.stride(cancel::PER_ITEM),
            &BTreeSet::new()
        ));
        assert_eq!(
            support.refusal(1),
            Some(if cut_first {
                Reason::NotJudged
            } else {
                Reason::NotInGuardTable
            })
        );
    }
}

#[test]
fn s3_review_late_branch_boundary_preserves_an_earlier_immediate() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0x75, 0x1e]);
    f.branch(0x1002, 0xe8, 0x1100);
    f.push(0x1007, 0x1300);
    f.put(0x100c, &[0xb8]);
    f.ptr(0x100e, 0x3000);
    f.put(0x1020, &[0xeb, 0xea]);
    f.put(0x1100, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    let image = f.image(true);
    let variant = oracle::variants()
        .into_iter()
        .find(|v| v.name == "nocf-k")
        .unwrap();
    let expected = oracle::run(&image, &seeds(&image, &[0x1000]), variant, &mut || false).unwrap();
    assert!(expected.accepted.contains_key(&0x1300));
    assert!(
        f.run(&[0x1000])
            .accepted
            .contains(&(0x1300, Evidence::CodeImmediate { site: 0x1008 }))
    );
}

#[test]
fn s3_review_consumed_guard_site_precedes_owner_demotion() {
    let mut nodes = Nodes::default();
    nodes.insert(0x1000, Node::default());
    nodes.insert(0x1300, Node::default());
    nodes.order();
    let proposals = [Proposal {
        owner_id: 0,
        target_id: 1,
        site: 0x1001,
        guard: true,
        source: OwnedSource::CodeImmediate,
        ..Proposal::default()
    }];
    let checkpoint = Checkpoint::never();
    let mut support = Support::default();
    assert!(support.sync(
        &proposals,
        &nodes,
        &mut checkpoint.stride(cancel::PER_ITEM),
        &BTreeSet::from([0x1001])
    ));
    assert_eq!(support.refusal(1), Some(Reason::Data));
}

#[test]
fn s3_review_r3_keeps_early_root_evidence_with_an_independent_call() {
    for cxx in [false, true] {
        let mut f = if cxx { Fixture::cxx() } else { Fixture::new() };
        let thunk = if cxx { 0x1400 } else { 0x1300 };
        let slot = if cxx { 0x3034 } else { 0x3100 };
        f.ptr(slot, thunk);
        f.branch(0x1000, 0xe8, thunk);
        f.put(0x1005, &[0xc3]);
        f.branch(thunk, 0xe9, 0x1600);
        f.put(0x1600, &[0xc3]);
        let image = s3_guard_image(&mut f);
        let roots = if cxx {
            BTreeSet::from([0x1000, 0x1100])
        } else {
            BTreeSet::from([0x1000])
        };
        let out = discover_metadata(
            &image,
            &roots,
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            &[],
            true,
        );
        let candidate = out.candidates.iter().find(|c| c.start == thunk).unwrap();
        assert_eq!(candidate.reason, Reason::JumpThunkTarget { target: 0x1600 });
        assert!(
            candidate
                .evidence
                .contains(&Evidence::RelocatedPointer { site: slot }),
            "{:?}",
            candidate.evidence
        );
        assert!(
            candidate
                .evidence
                .contains(&Evidence::DirectCall { site: 0x1000 })
        );
    }
}

#[test]
fn s3_full_shadow_recomputes_pointer_immediate_and_forwarding_rounds() {
    let mut f = Fixture::new();
    f.ptr(0x3100, 0x1200);
    f.push(0x1200, 0x1400);
    f.put(0x1205, &[0xc3]);
    f.branch(0x1400, 0xe9, 0x1600);
    f.put(0x1600, &[0xc3]);
    f.put(0x1000, &[0xc3]);
    let image = f.image(true);
    let roots = BTreeSet::from([0x1000]);
    let mut shadow =
        validation::s3::Shadow::new(&image, &roots, &Budget::for_image(&image), &[], 0, false);
    let (out, trace) = validation::capture(|| {
        discover(
            &image,
            &roots,
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
        )
    });
    for round in &trace {
        shadow.check(
            round.round,
            &round
                .nodes
                .iter()
                .map(|(&at, n)| (at, n.clone()))
                .collect::<Vec<_>>(),
            &round.pending,
        );
    }
    assert_eq!(shadow.checked(), trace.len());
    assert!(trace.len() >= 3);
    shadow.finish(&out);
}

#[test]
#[should_panic(expected = "S3 shadow round")]
fn s3_full_shadow_detects_an_injected_transition() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let roots = BTreeSet::from([0x1000]);
    let mut shadow =
        validation::s3::Shadow::new(&image, &roots, &Budget::for_image(&image), &[], 0, false);
    let (_, mut trace) = validation::capture(|| {
        discover(
            &image,
            &roots,
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
        )
    });
    trace[0].nodes.get_mut(&0x1200).unwrap().accepted = false;
    shadow.check(
        trace[0].round,
        &trace[0]
            .nodes
            .iter()
            .map(|(&at, n)| (at, n.clone()))
            .collect::<Vec<_>>(),
        &trace[0].pending,
    );
}

#[test]
fn s3_full_shadow_is_connected_to_discovery() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let mut work = Work::for_image(&image, Budget::for_image(&image).byte_limit);
    work.s3_shadow = true;
    let work = Rc::new(work);
    let out = discover_with_work(
        &image,
        &[0x1000].into(),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(work.s3_shadow_rounds.get() >= 2);
    assert_eq!(accepted(&out), [0x1200].into());
}

fn s3_shadow_run(f: &Fixture, bytes: Option<u64>, scope: u64) -> Output {
    let image = f.image(true);
    let mut budget = bytes.map_or_else(
        || Budget::for_image(&image),
        |n| Budget::with_limits(n, crate::limits::MAX_FUNCTION_CANDIDATES),
    );
    let mut work = Work::for_image(&image, budget.byte_limit);
    work.s3_shadow = true;
    let work = Rc::new(work);
    let out = discover_with_work(
        &image,
        &[0x1000].into(),
        &mut budget,
        &Checkpoint::never(),
        false,
        work.clone(),
        scope,
    );
    assert!(work.s3_shadow_rounds.get() > 0);
    out
}

#[test]
fn s3_full_shadow_decode_cut_checks_the_final_refusals() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x90; 100]);
    f.put(0x1264, &[0xc3]);
    let out = s3_shadow_run(&f, Some(40), 0);
    assert!(out.usage.bounds["decode_bytes"].bound);
}

#[test]
fn s3_full_shadow_round_cut_checks_unwalked_candidates() {
    let mut f = Fixture::new();
    for n in 0..70 {
        let at = 0x1000 + 8 * n;
        f.branch(at, 0xe8, at + 8);
        f.put(at + 5, &[0xc3]);
    }
    f.put(0x1000 + 8 * 70, &[0xc3]);
    let out = s3_shadow_run(&f, None, 0);
    assert!(out.usage.bounds["promotion_rounds"].bound);
}

#[test]
fn s3_full_shadow_scope_cut_keeps_source_rounds_running() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x3000);
    f.branch(0x1005, 0xe8, 0x1700);
    f.branch(0x100a, 0xe8, 0x1200);
    f.put(0x100f, &[0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.put(0x1200, &[0xc3]);
    f.word(0x3010, 0xffff_fffe);
    f.ptr(0x3018, 0x1400);
    f.put(0x1400, &[0xc3]);
    let out = s3_shadow_run(&f, None, MAX_SCOPE_RECORDS_PER_IMAGE);
    assert!(out.usage.bounds["scope_records"].bound);
    assert!(accepted(&out).contains(&0x1200));
}

#[test]
fn s3_full_shadow_table_entry_cut_checks_consumed_pointer_slots() {
    let mut f = Fixture::new();
    f.data.resize(0x3000, 0);
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x4000);
    f.put(0x1400, &[0xc3]);
    for n in 0..1025 {
        f.ptr(0x4000 + 4 * n, 0x1400);
    }
    let out = s3_shadow_run(&f, None, 0);
    assert!(out.usage.bounds["jump_entries_per_table"].bound);
}

#[test]
fn s3_full_shadow_strict_funcinfo_cut_is_recomputed() {
    let out = s3_shadow_run(&Fixture::cxx(), None, MAX_SCOPE_RECORDS_PER_IMAGE - 1);
    assert!(out.usage.bounds["scope_records"].bound);
}

#[test]
fn s3_owned_source_cut_before_first_judgement_keeps_unpublished_evidence_empty() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.branch(0x1100, 0xe8, 0x1300);
    f.put(0x1105, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    f.put(0x1300, &[0xc3]);
    let image = f.image(true);
    let work = Rc::new(Work {
        proposal_limit: 1,
        ..Work::new()
    });
    let out = discover_with_work(
        &image,
        &[0x1000, 0x1100].into(),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(work.proposal_cut.get());
    let candidate = out.candidates.iter().find(|c| c.start == 0x1200).unwrap();
    assert_eq!(candidate.reason, Reason::NotJudged);
    assert!(
        candidate.evidence.is_empty(),
        "unpublished sources: {:?}",
        candidate.evidence
    );
}

#[test]
fn s3_source_cut_excludes_proposals_after_the_retained_support_phase() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1400);
    f.branch(0x1005, 0xe8, 0x1800);
    f.put(0x100a, &[0xc3]);
    f.push(0x1100, 0x1600);
    f.branch(0x1105, 0xe9, 0x1600);
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    f.branch(0x1800, 0xe8, 0x1900);
    f.put(0x1805, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    f.put(0x1900, &[0xc3]);
    let image = f.image(true);
    let work = Rc::new(Work {
        proposal_limit: 4,
        ..Work::new()
    });
    let out = discover_with_work(
        &image,
        &[0x1000, 0x1100].into(),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(work.proposal_cut.get());
    let candidate = out.candidates.iter().find(|c| c.start == 0x1600).unwrap();
    assert_eq!(candidate.reason, Reason::InsideBody { owner: 0x1100 });
    assert_eq!(
        candidate.evidence,
        vec![Evidence::CodeImmediate { site: 0x1101 }]
    );
}
#[test]
fn r9_branch_only_journal_charges_only_target_addresses() {
    let work = Work::new();
    let mut events = R9Events::default();
    for at in 0..100 {
        assert!(events.push(R9Event::Target(at), &work, 0, 0));
    }
    assert!(events.bytes() <= exact_block(128, std::mem::size_of::<u32>()));
}

/// X86-NOCF-PERF: a journal reused from an earlier, longer walk charges
/// every push exactly as a journal made for this walk does (the same
/// `bytes()`, the same counted walk bytes and the same peak after each
/// push), and keeps at most its retained entries between walks.
#[test]
fn a_reused_r9_journal_charges_as_a_fresh_one() {
    fn replay(events: &mut R9Events) -> Vec<(u64, u64, u64)> {
        let work = Work::new();
        let mut seen = Vec::new();
        for n in 0..700u32 {
            let event = if n % 7 == 3 {
                R9Event::Violation {
                    at: n,
                    begin: 0,
                    end: 0,
                }
            } else {
                R9Event::Target(n)
            };
            assert!(events.push(event, &work, 16, 32));
            seen.push((
                events.bytes(),
                work.held[Held::Walk as usize].get(),
                work.held_peak.get(),
            ));
        }
        seen
    }
    let mut fresh = R9Events::default();
    let expected = replay(&mut fresh);
    let mut reused = R9Events::default();
    let work = Work::new();
    for n in 0..5000u32 {
        assert!(reused.push(R9Event::Target(n), &work, 0, 0));
        if n < 600 {
            assert!(reused.push(
                R9Event::Violation {
                    at: n,
                    begin: 0,
                    end: 0
                },
                &work,
                0,
                0
            ));
        }
    }
    reused.end();
    assert!(reused.targets.capacity() <= R9_TARGETS_RETAINED);
    assert!(reused.violations.capacity() <= R9_VIOLATIONS_RETAINED);
    assert!(reused.targets.capacity() > 0, "the test reuses a kept list");
    assert_eq!(reused.bytes(), 0, "nothing is charged between walks");
    reused.begin();
    assert_eq!(replay(&mut reused), expected);
}

#[test]
fn s3_source_cut_before_first_judgement_keeps_unpublished_evidence_empty() {
    let mut f = Fixture::new();
    f.put(0x1200, &[0xc3]);
    f.ptr(0x3100, 0x1200);
    f.ptr(0x3104, 0x1200);
    let image = f.image(true);
    let work = Rc::new(Work {
        proposal_limit: 1,
        ..Work::new()
    });
    let out = discover_with_work(
        &image,
        &[0x1000].into(),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(work.proposal_cut.get());
    let candidate = out.candidates.iter().find(|c| c.start == 0x1200).unwrap();
    assert_eq!(candidate.reason, Reason::NotJudged);
    assert!(
        candidate.evidence.is_empty(),
        "unpublished roots: {:?}",
        candidate.evidence
    );
}

#[test]
fn s3_cut_inside_judge_after_phase1_keeps_completed_evidence_sites() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.push(0x1900, 0x1600);
    f.put(0x1905, &[0xc3]);
    f.push(0x1200, 0x1600);
    f.put(0x1205, &[0xc3]);
    f.put(0x1600, &[0xc3]);
    let image = f.image(true);
    let work = Rc::new(Work {
        cut_after_source_phase1: Some(2),
        ..Work::new()
    });
    let out = discover_with_work(
        &image,
        &[0x1000, 0x1900].into(),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(work.cut.get());
    let candidate = out.candidates.iter().find(|c| c.start == 0x1600).unwrap();
    assert_eq!(
        candidate.evidence,
        vec![Evidence::CodeImmediate { site: 0x1901 }]
    );
}

/// X86-FINALLY-PORT: the library's shadow and every comparison here are
/// generated from the laboratory revision `x86_recall_fin.rs`, frozen at the
/// text c6971d02 committed, so an edit to it would move the reference these
/// tests hold production to. Pinned here because the gate runs the lib
/// tests (the same pin in `examples/funcpeval/lab_fin.rs` runs only with the
/// examples): SHA-256 of its text with CRLF read as LF.
#[test]
fn the_decision_revision_is_byte_identical() {
    use sha2::{Digest, Sha256};
    let text = include_str!("../../../examples/funcpeval/x86_recall_fin.rs").replace("\r\n", "\n");
    let digest: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest, "1de22cab7501caac068dd4277b3f24719d03c613fbb55e99629f6cce3efec0e5",
        "x86_recall_fin.rs moved"
    );
}

/// X86-H9: the decision oracle since X86-H9 is the revision
/// `x86_recall_h9.rs` (`h9-pre`), the library's shadow and every comparison
/// here, frozen from this task on as `x86_recall_fin.rs` is: SHA-256 of its
/// text with CRLF read as LF.
#[test]
fn the_h9_decision_revision_is_byte_identical() {
    use sha2::{Digest, Sha256};
    let text = include_str!("../../../examples/funcpeval/x86_recall_h9.rs").replace("\r\n", "\n");
    let digest: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest, "96902ec7d0272f28a77e3385cd67e2a51e2106eed05c03cd7cfc059b7d603022",
        "x86_recall_h9.rs moved"
    );
}

/// X86-NOCF-D2: the decision oracle from X86-NOCF-D2 to X86-SHADOW-K was the
/// revision `x86_recall_nocf.rs` (`nocf-abdl`), frozen from that task on as
/// `x86_recall_h9.rs` is: SHA-256 of its text with CRLF read as LF.
#[test]
fn the_nocf_decision_revision_is_byte_identical() {
    use sha2::{Digest, Sha256};
    let text = include_str!("../../../examples/funcpeval/x86_recall_nocf.rs").replace("\r\n", "\n");
    let digest: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest, "9aa3f9858e577c86c916a51b1cdb988aca8a02234f6701df7b9ce1e112030ec3",
        "x86_recall_nocf.rs moved"
    );
}

/// X86-SHADOW-K: the decision oracle since X86-SHADOW-K is the revision
/// `x86_recall_nocfk.rs` (`nocf-k`), the library's shadow and every
/// comparison here, frozen from this task on as `x86_recall_nocf.rs` is:
/// SHA-256 of its text with CRLF read as LF.
#[test]
fn the_nocfk_decision_revision_is_byte_identical() {
    use sha2::{Digest, Sha256};
    let text =
        include_str!("../../../examples/funcpeval/x86_recall_nocfk.rs").replace("\r\n", "\n");
    let digest: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest, "813ba5d329074477a43f97fcad20887ed3736f7cc15e5fb70cc2b9861f9d02de",
        "x86_recall_nocfk.rs moved"
    );
}

/// X86-NOCF-D2 rule (l) (`x86_recall_nocf.rs`, `nocf_lea`): `lea r32,[disp32]`
/// whose displacement is a relocation site, with no base and no index,
/// names its target as `mov r32,imm32` does: a code immediate, proposed by
/// the walk's owner through the same refusals. A displacement that is not
/// relocated, or one with a base register, names nothing. The shadow holds
/// every round to the revision.
#[test]
fn x86_nocf_lea_of_a_relocated_absolute_address_is_a_code_immediate() {
    let mut f = Fixture::new();
    // lea eax,[0x10001200] (8D 05 disp32), relocated.
    f.put(0x1000, &[0x8d, 0x05]);
    f.ptr(0x1002, 0x1200);
    // lea ecx,[0x10001300] (8D 0D disp32), not relocated.
    f.put(0x1006, &[0x8d, 0x0d]);
    f.put(0x1008, &(0x1000_1300u32).to_le_bytes());
    // lea edx,[esi+0x10001400] (8D 96 disp32), relocated but with a base.
    f.put(0x100c, &[0x8d, 0x96]);
    f.ptr(0x100e, 0x1400);
    f.put(0x1012, &[0xc3]);
    for at in [0x1200, 0x1300, 0x1400] {
        f.put(at, &[0xc3]);
    }
    let out = f.run(&[0x1000]);
    assert!(
        out.accepted
            .contains(&(0x1200, Evidence::CodeImmediate { site: 0x1002 })),
        "{:?} {:?}",
        out.accepted,
        out.candidates
    );
    assert!(!accepted(&out).contains(&0x1300));
    assert!(!accepted(&out).contains(&0x1400));
}

/// X86-H9 (`x86_recall_h9.rs`, `h9-pre`): a dispatch table is read before
/// the first round, so the case labels its relocated slots name are `Data`
/// before any walk, even where no walk ever reaches the `jmp` (here the
/// switch's function is never called). Without the pre-read, on an image
/// with no CF table, each label is an admissible relocated-pointer root:
/// walked, and published as a start. The shadow holds every round to the
/// revision.
#[test]
fn x86_h9_case_labels_of_a_dispatch_table_are_data_before_any_walk() {
    let mut f = Fixture::new();
    f.put(0x1000, &[0xc3]);
    f.put(0x1200, &[0xff, 0x24, 0x85]);
    f.ptr(0x1203, 0x3000);
    f.ptr(0x3000, 0x1400);
    f.ptr(0x3004, 0x1420);
    f.put(0x1400, &[0xc3]);
    f.put(0x1420, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert_eq!(reason(&out, 0x1400), Some(Reason::Data));
    assert_eq!(reason(&out, 0x1420), Some(Reason::Data));
    assert_eq!(accepted(&out), BTreeSet::new());
    // The walk's own read of a table read early adds nothing: a reached
    // switch's labels are `Data` too, and its cases are walked as before.
    let mut f = table_fixture();
    f.ptr(0x1203, 0x3000);
    f.ptr(0x3000, 0x1400);
    f.ptr(0x3004, 0x1420);
    let out = f.run(&[0x1000]);
    assert_eq!(accepted(&out), BTreeSet::from([0x1200, 0x1500]));
    assert_eq!(reason(&out, 0x1400), Some(Reason::Data));
    assert_eq!(reason(&out, 0x1420), Some(Reason::Data));
}

/// X86-H9: a non-call discovery appearing or leaving refreshes the geometry
/// of the owners whose runs hold it, not the whole index. The answers equal
/// a fresh index's after every change, and the relation visits of the
/// changes stay far below one rebuild of `OWNERS` bodies per change (before
/// the fix each change rebuilt every owner: about 3 visits per strong row).
#[test]
fn x86_h9_a_non_call_change_refreshes_only_the_owners_that_hold_it() {
    const OWNERS: u32 = 64;
    const ROWS: u32 = 256;
    const CHANGES: usize = 20;
    let checkpoint = Checkpoint::never();
    let work = Rc::new(Work::new());
    let mut nodes = BTreeMap::new();
    let mut bodies = BTreeMap::new();
    let x = 0x10_0000 + ROWS * 4;
    for n in 0..OWNERS {
        let at = 0x10_0000 + 0x1_0000 * n;
        nodes.insert(
            at,
            Node {
                accepted: true,
                call: true,
                ..Node::default()
            },
        );
        let mut body = Body::default();
        body.cover(at, at + ROWS * 4, false, false);
        for k in 0..ROWS {
            body.code.starts.push(at + 4 * k);
            body.code.flags.push(0x14);
            body.strong.starts.push(at + 4 * k);
            body.strong.flags.push(0x14);
        }
        if n == 0 {
            // The first owner reaches `x` on a weak path only: its inside
            // runs hold `x` exactly while `x` is a non-call discovery.
            body.cover(x, x + 4, false, true);
            body.code.starts.push(x);
            body.code.flags.push(0x24);
        }
        bodies.insert(at, body);
    }
    nodes.insert(x, Node::default());
    let mut graph = Relations::new(&nodes, &bodies, work.clone(), &checkpoint);
    let owner = 0x10_0000;
    let before = work.relations.get();
    for change in 0..CHANGES {
        nodes.get_mut(&x).unwrap().accepted = change % 2 == 0;
        graph.sync(&nodes, &bodies);
        assert!(!work.cut.get());
        let fresh = Relations::new(&nodes, &bodies, Rc::new(Work::new()), &checkpoint);
        for at in [owner, x, 0x11_0000] {
            assert_eq!(graph.targets(at), fresh.targets(at), "targets {at:x}");
            assert_eq!(graph.incoming(at), fresh.incoming(at), "incoming {at:x}");
        }
        assert_eq!(
            graph.cause(owner, x),
            fresh.cause(owner, x),
            "change {change}"
        );
        assert_eq!(
            graph.cause(owner, x).is_some(),
            change % 2 == 0,
            "x is inside its owner exactly while it is a discovery"
        );
    }
    let used = work.relations.get() - before;
    let rebuild = u64::from(OWNERS * ROWS);
    eprintln!(
        "{CHANGES} non-call changes over {OWNERS} owners of {ROWS} rows: {used} relation visits"
    );
    assert!(
        used < CHANGES as u64 * rebuild / 8,
        "{CHANGES} non-call changes cost {used} relation visits, against {rebuild} rows per rebuild"
    );
}

/// Audit register L1 (X86-C2), first fixture: x86 discovery on a module read
/// back out of memory, the dump path, decides as it does on the file. A
/// direct call's target is published with the same evidence by
/// `FunctionMap::of` over the file and `of_mapped_memory` over the module
/// mapped at its base.
#[test]
fn l1_a_module_read_out_of_memory_discovers_as_its_file_does() {
    use remu64::memory::OwnedMemory;
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let from_file = FunctionMap::of(&image, None);
    let mut memory = OwnedMemory::<{ remu64::DEFAULT_PAGE_SIZE }>::new();
    image.map_into(&mut memory).expect("maps");
    let from_memory =
        FunctionMap::of_mapped_memory(&memory, image.base(), None).expect("the module reads");
    let starts = |map: &FunctionMap| -> Vec<(u32, Vec<Evidence>)> {
        map.functions()
            .iter()
            .map(|f| (f.start, f.evidence.clone()))
            .collect()
    };
    assert_eq!(starts(&from_memory), starts(&from_file));
    assert!(
        from_memory
            .function_starting_at(0x1200)
            .is_some_and(|f| f.evidence.contains(&Evidence::DirectCall { site: 0x1000 })),
        "{:?}",
        starts(&from_memory)
    );
    assert!(from_memory.diagnostics().by_code("PE0376").is_empty());
}

/// Audit register L1 (X86-C2), second fixture: a dump that did not capture
/// the module's relocation page. The directory is declared but its bytes are
/// not held, so the relocation read gives no site; discovery is refused for
/// the whole image as it is for an image without relocations (`PE0376`,
/// `NoRelocations`): the call target stays a candidate and nothing is
/// published from discovery. Pins today's answer: a partly captured `.reloc`
/// costs every x86 start (adversarial F7, P-4).
#[test]
fn l1_b_a_dump_without_its_relocation_page_discovers_nothing() {
    use remu64::memory::{MemoryTrait as _, OwnedMemory};
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0xc3]);
    let image = f.image(true);
    let (reloc_rva, _) = image.data_directory(5).expect("a relocation directory");
    let mut memory = OwnedMemory::<{ remu64::DEFAULT_PAGE_SIZE }>::new();
    image.map_into(&mut memory).expect("maps");
    memory
        .unmap(image.base() + u64::from(reloc_rva & !0xfff), 0x1000)
        .expect("unmaps the relocation page");
    let map = FunctionMap::of_mapped_memory(&memory, image.base(), None).expect("the dump reads");
    assert!(map.function_starting_at(0x1200).is_none());
    assert!(
        map.candidates()
            .iter()
            .any(|c| c.start == 0x1200 && c.reason == Reason::NoRelocations),
        "{:?}",
        map.candidates()
    );
    assert_eq!(map.diagnostics().by_code("PE0376").len(), 1);
}

/// X86-NOCF-D2a (`x86_recall_nocf.rs`, `nocf_reg_bounded`): a switch whose
/// entry is loaded into a register, `mov r32,[idx*4+T]; jmp r32`, with its
/// range check found before it. Two such tables sit back to back. The first
/// switch's index is spilled to the stack and reloaded (`cmp eax,2; ja`,
/// three entries), the second compares it directly (`cmp eax,2; jae`, two
/// entries). Their slots are `Data` before any walk, and the walk follows
/// them, so a callee reached only from a case block is found. The relocated
/// code pointer right after the second table's bound is not one of its
/// slots. A third switch has no range check: its table is neither consumed
/// nor followed. The shadow holds every round to the revision.
#[test]
fn dispatch_label_warning_ignores_a_start_with_an_independent_pointer() {
    let mut f = Fixture::new();
    f.data.resize(0x4000, 0);
    // cmp eax,1023; ja default; mov edx,[eax*4+table]; jmp edx.
    f.put(0x1000, &[0x3d, 0xff, 3, 0, 0, 0x77, 9, 0x8b, 0x14, 0x85]);
    f.ptr(0x100a, 0x4000);
    f.put(0x100e, &[0xff, 0xe2, 0xc3]);
    for n in 0..1024 {
        f.ptr(0x4000 + n * 4, 0x1400);
    }
    f.ptr(0x5000, 0x1500);
    // An ordinary pointer object, separated from the marked suffix.
    f.ptr(0x6000, 0x1500);
    f.put(0x1400, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert!(accepted(&out).contains(&0x1500));
    assert!(
        out.accepted
            .contains(&(0x1500, Evidence::RelocatedPointer { site: 0x5000 }))
    );
    assert!(
        out.accepted
            .contains(&(0x1500, Evidence::RelocatedPointer { site: 0x6000 }))
    );
    assert!(
        out.diagnostics.by_code("PE0377").is_empty(),
        "an unmarked observed root independently supports this genuine function: {:?}",
        out.diagnostics
    );
}

#[test]
fn dispatch_label_warning_covers_a_saturated_guarded_register_table() {
    let mut f = Fixture::new();
    f.data.resize(0x3000, 0);
    // cmp eax,1023; ja default; mov edx,[eax*4+table]; jmp edx.
    f.put(0x1000, &[0x3d, 0xff, 3, 0, 0, 0x77, 9, 0x8b, 0x14, 0x85]);
    f.ptr(0x100a, 0x4000);
    f.put(0x100e, &[0xff, 0xe2, 0xc3]);
    for n in 0..1024 {
        f.ptr(0x4000 + n * 4, 0x1400);
    }
    f.ptr(0x5000, 0x1500);
    f.put(0x1400, &[0xc3]);
    f.put(0x1500, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert!(accepted(&out).contains(&0x1500));
    assert!(
        out.diagnostics
            .by_code("PE0377")
            .iter()
            .any(|d| d.message.contains("1 start(s)")),
        "the saturated register table leaves an accepted root in its following run: {:?}",
        out.diagnostics
    );
}

#[test]
fn dispatch_label_warning_does_not_attribute_bad_slots_to_a_refused_guard() {
    let mut f = Fixture::new();
    // A valid bound of two, but the second slot does not point to code.
    f.put(0x1000, &[0x83, 0xf8, 1, 0x77, 9, 0x8b, 0x04, 0x85]);
    f.ptr(0x1008, 0x3100);
    f.put(0x100c, &[0xff, 0xe0, 0xc3]);
    f.ptr(0x3100, 0x1200);
    f.ptr(0x3104, 0x9000);
    f.put(0x1200, &[0xc3]);
    let out = f.run(&[0x1000]);
    assert!(accepted(&out).contains(&0x1200));
    assert!(
        out.diagnostics.by_code("PE0377").is_empty(),
        "slot validation failed after a successful guard: {:?}",
        out.diagnostics
    );
}

#[test]
fn x86_nocf_a_register_switch_with_a_proven_bound_is_consumed_and_followed() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.branch(0x1005, 0xe8, 0x1300);
    f.branch(0x100a, 0xe8, 0x1200);
    f.put(0x100f, &[0xc3]);
    // mov eax,[ebp+8]; mov [ebp-4],eax; cmp eax,2; ja 0x1117;
    // mov ecx,[ebp-4]; mov edx,[ecx*4+0x10003100]; jmp edx; ret.
    f.put(
        0x1100,
        &[
            0x8b, 0x45, 0x08, 0x89, 0x45, 0xfc, 0x83, 0xf8, 0x02, 0x77, 0x0c, 0x8b, 0x4d, 0xfc,
            0x8b, 0x14, 0x8d,
        ],
    );
    f.ptr(0x1111, 0x3100);
    f.put(0x1115, &[0xff, 0xe2, 0xc3]);
    // mov eax,[esp+4]; cmp eax,2; jae 0x1312; mov eax,[eax*4+0x1000310c];
    // jmp eax; ret.
    f.put(
        0x1300,
        &[
            0x8b, 0x44, 0x24, 0x04, 0x83, 0xf8, 0x02, 0x73, 0x09, 0x8b, 0x04, 0x85,
        ],
    );
    f.ptr(0x130c, 0x310c);
    f.put(0x1310, &[0xff, 0xe0, 0xc3]);
    // No range check: mov eax,[esp+4]; mov edx,[eax*4+0x10003200]; jmp edx.
    f.put(0x1200, &[0x8b, 0x44, 0x24, 0x04, 0x8b, 0x14, 0x85]);
    f.ptr(0x1207, 0x3200);
    f.put(0x120b, &[0xff, 0xe2]);
    for (slot, target) in [
        (0x3100, 0x1400),
        (0x3104, 0x1420),
        (0x3108, 0x1440),
        (0x310c, 0x1460),
        (0x3110, 0x1480),
        (0x3114, 0x14a0),
        (0x3200, 0x14c0),
        (0x3204, 0x14e0),
    ] {
        f.ptr(slot, target);
    }
    f.branch(0x1400, 0xe8, 0x1600);
    f.put(0x1405, &[0xc3]);
    for at in [
        0x1420, 0x1440, 0x1460, 0x1480, 0x14a0, 0x14c0, 0x14e0, 0x1600,
    ] {
        f.put(at, &[0xc3]);
    }
    let out = f.run(&[0x1000]);
    for at in [0x1400, 0x1420, 0x1440, 0x1460, 0x1480] {
        assert_eq!(
            reason(&out, at),
            Some(Reason::Data),
            "{at:#x}: {:?}",
            out.candidates
        );
    }
    let found = accepted(&out);
    assert!(found.contains(&0x1600), "{found:x?}");
    for at in [0x14a0, 0x14c0, 0x14e0] {
        assert_ne!(reason(&out, at), Some(Reason::Data), "{at:#x}");
    }
}

/// X86-TABLE-ORDER (Codex review of D2/D2a, finding 1; the decision
/// revision nocf-k): a table read takes the reading dispatch's own cap,
/// whichever dispatch read the table first. A register switch with a proven
/// bound of two (0x1100) and a `jmp [idx*4+T]` (0x1300) share one
/// three-slot table and are walked in the same round. The switch follows two
/// entries, the `FF 24` form all three, so the callee of the third case
/// (0x1600) is found in strict and in reverse queue order, and the two
/// orders accept the same set. Under the first reader's cap, strict order
/// (the switch first) missed it. X86-SHADOW-K: both orders run the S3
/// shadow, nocf-k, which keys its table cache by (table, cap).
#[test]
fn x86_table_order_a_shared_table_takes_each_readers_own_cap_in_both_orders() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.branch(0x1005, 0xe8, 0x1300);
    f.put(0x100a, &[0xc3]);
    // mov eax,[esp+4]; cmp eax,1; ja 0x1112; mov eax,[eax*4+0x10003100];
    // jmp eax; ret.
    f.put(
        0x1100,
        &[
            0x8b, 0x44, 0x24, 0x04, 0x83, 0xf8, 0x01, 0x77, 0x09, 0x8b, 0x04, 0x85,
        ],
    );
    f.ptr(0x110c, 0x3100);
    f.put(0x1110, &[0xff, 0xe0, 0xc3]);
    // jmp [eax*4+0x10003100].
    f.put(0x1300, &[0xff, 0x24, 0x85]);
    f.ptr(0x1303, 0x3100);
    for (slot, target) in [(0x3100, 0x1400), (0x3104, 0x1420), (0x3108, 0x1440)] {
        f.ptr(slot, target);
    }
    f.branch(0x1440, 0xe8, 0x1600);
    f.put(0x1445, &[0xc3]);
    for at in [0x1400, 0x1420, 0x1600] {
        f.put(at, &[0xc3]);
    }
    let image = f.image(true);
    let run = |reverse: bool| {
        let mut work = Work::for_image(&image, Budget::for_image(&image).byte_limit);
        work.s3_shadow = true;
        let work = Rc::new(work);
        let out = discover_with_work(
            &image,
            &[0x1000].into_iter().collect(),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            reverse,
            work.clone(),
            0,
        );
        assert!(work.s3_shadow_rounds.get() >= 2, "reverse {reverse}");
        out
    };
    let strict = run(false);
    let reverse = run(true);
    for (order, out) in [("strict", &strict), ("reverse", &reverse)] {
        for at in [0x1400, 0x1420, 0x1440] {
            assert_eq!(
                reason(out, at),
                Some(Reason::Data),
                "{order} {at:#x}: {:?}",
                out.candidates
            );
        }
        let found = accepted(out);
        assert!(found.contains(&0x1600), "{order}: {found:x?}");
    }
    assert_eq!(strict.accepted, reverse.accepted);
    assert_eq!(strict.candidates, reverse.candidates);
}

/// X86-NOCF-D2a (review finding): under the first reader's cap, that cap
/// held for one round only, as the revision clears its table cache at each
/// round. The register switch at 0x1100 (bound two) reads the three-slot table in
/// one round; the `jmp [idx*4+T]` at 0x1300 over the same table is a
/// callee of its first case, so it is walked in a later round, reads the
/// table afresh and follows all three slots: the callee of the third case
/// is found. Since X86-TABLE-ORDER each reader takes its own cap in any
/// round; this stays as the case where nocf-abdl, the shadow until
/// X86-SHADOW-K, agreed with the library (nocf-k, the shadow since, agrees
/// on both fixtures).
#[test]
fn x86_nocf_a_bounded_first_read_caps_its_table_for_one_round() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1100);
    f.put(0x1005, &[0xc3]);
    // mov eax,[esp+4]; cmp eax,1; ja 0x1112; mov eax,[eax*4+0x10003100];
    // jmp eax; ret.
    f.put(
        0x1100,
        &[
            0x8b, 0x44, 0x24, 0x04, 0x83, 0xf8, 0x01, 0x77, 0x09, 0x8b, 0x04, 0x85,
        ],
    );
    f.ptr(0x110c, 0x3100);
    f.put(0x1110, &[0xff, 0xe0, 0xc3]);
    // jmp [eax*4+0x10003100].
    f.put(0x1300, &[0xff, 0x24, 0x85]);
    f.ptr(0x1303, 0x3100);
    for (slot, target) in [(0x3100, 0x1400), (0x3104, 0x1420), (0x3108, 0x1440)] {
        f.ptr(slot, target);
    }
    f.branch(0x1400, 0xe8, 0x1300);
    f.put(0x1405, &[0xc3]);
    f.branch(0x1440, 0xe8, 0x1600);
    f.put(0x1445, &[0xc3]);
    for at in [0x1420, 0x1600] {
        f.put(at, &[0xc3]);
    }
    let out = f.run(&[0x1000]);
    for at in [0x1400, 0x1420, 0x1440] {
        assert_eq!(
            reason(&out, at),
            Some(Reason::Data),
            "{at:#x}: {:?}",
            out.candidates
        );
    }
    let found = accepted(&out);
    assert!(found.contains(&0x1300), "{found:x?}");
    assert!(found.contains(&0x1600), "{found:x?}");
}

/// X86-BOUNDS-a (F2, Codex review finding 2): a failed register-switch guard
/// search is polled at the engine's stride. Each 64-byte block is 40 NOPs,
/// `ja +9`, `mov eax,[eax*4+T]` (T relocated) and `jmp eax`, with no compare:
/// every one of the 39 windows tiles onto the `ja` and none gives a check, so
/// each site decodes 2 + 3 + ... + 40 = 819 instructions and finds nothing.
/// The control has `nop; nop` in place of the `ja`, and its search stops at
/// the first byte check. The two images are otherwise byte for byte the
/// same, so the asks the shape adds over the control are the asks its guard
/// searches make: at least one per stride of their decodes, so a cancel is
/// seen within one stride of decodes.
#[test]
fn x86_bounds_a_a_failed_guard_search_asks_once_per_stride_of_decodes() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    const BLOCKS: u32 = 60;
    let shape = |ja: bool| {
        let mut f = Fixture::new();
        f.put(0x1000, &[0xc3]);
        for k in 0..BLOCKS {
            let at = 0x1040 + 64 * k;
            f.put(at, &[0x90; 40]);
            f.put(at + 40, if ja { &[0x77, 0x09] } else { &[0x90, 0x90] });
            f.put(at + 42, &[0x8b, 0x04, 0x85]);
            f.ptr(at + 45, 0x3100);
            f.put(at + 49, &[0xff, 0xe0]);
        }
        f
    };
    let asks = |ja: bool| {
        let image = shape(ja).image(true);
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let probe: crate::cancel::CancelProbe = Arc::new(move || {
            seen.fetch_add(1, Ordering::Relaxed);
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let out = discover(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &checkpoint,
        );
        assert!(!checkpoint.was_cancelled());
        (count.load(Ordering::Relaxed), accepted(&out))
    };
    let (shape_asks, shape_found) = asks(true);
    let (control_asks, control_found) = asks(false);
    assert_eq!(shape_found, control_found);
    let decodes = (BLOCKS * 819) as usize;
    let stride = crate::cancel::PER_ITEM as usize;
    let added = shape_asks.saturating_sub(control_asks);
    assert!(
        added + 1 >= decodes / stride,
        "{decodes} guard-search decodes added {added} asks ({shape_asks} against {control_asks}); one per {stride} is due"
    );
    assert!(
        added <= decodes / stride + 2,
        "{decodes} guard-search decodes added {added} asks: more than one per stride"
    );
}

/// X86-BOUNDS-a (F3, Codex review finding 3): every dispatch-slot read is
/// accounted, the 1025th-entry lookahead of a cut table included. Seventeen
/// `jmp [eax*4+T]` sites, each over its own table of 1,025 code pointers,
/// against a slot allowance set to what the allowance formula gives an
/// image with 0x4000 code bytes (this fixture's `.text` is 0x1000 bytes, so
/// `slot_limit` is set explicitly): 17 * 1024 = 17,408 slots. The pre-read takes each table's first 1,024
/// slots, exactly the allowance; each walk finds them cached and reads the
/// 1,025th, uncached, to see that the table was cut. So 17 * 1025 slots are
/// read, and the stated allowance must hold them all, with no decision moved:
/// no slot cut, and every table cut by its 1,024-entry bound.
#[test]
fn x86_bounds_a_the_overflow_lookahead_is_held_to_the_stated_allowance() {
    const TABLES: u32 = 17;
    let mut f = Fixture::new();
    f.data.resize(0x13000, 0);
    for k in 0..TABLES {
        f.branch(0x1000 + 5 * k, 0xe8, 0x1100 + 16 * k);
        let table = 0x4000 + 0x1010 * k;
        f.put(0x1100 + 16 * k, &[0xff, 0x24, 0x85]);
        f.ptr(0x1103 + 16 * k, table);
        for n in 0..1025 {
            f.ptr(table + 4 * n, 0x1400);
        }
    }
    f.put(0x1000 + 5 * TABLES, &[0xc3]);
    f.put(0x1400, &[0xc3]);
    let image = f.image(true);
    let allowance = crate::limits::x86_relative_limit(
        u64::MAX,
        crate::limits::X86_DISPATCH_SLOTS_PER_64_BUDGET_BYTES,
        4 * 0x4000 + (1 << 20),
    );
    assert_eq!(allowance, u64::from(TABLES) * 1024);
    let work = Rc::new(Work {
        slot_limit: allowance,
        ..Work::for_image(&image, Budget::for_image(&image).byte_limit)
    });
    let out = discover_with_work(
        &image,
        &BTreeSet::from([0x1000]),
        &mut Budget::for_image(&image),
        &Checkpoint::never(),
        false,
        work.clone(),
        0,
    );
    assert!(!work.slot_cut.get(), "the counted reads fit the allowance");
    let slots = &out.usage.bounds["dispatch_slot_reads"];
    assert_eq!((slots.used, slots.limit), (allowance, allowance));
    assert!(out.usage.bounds["jump_entries_per_table"].bound);
    let row = |field: fn(&crate::function_map::DiscoveryBound) -> u64| {
        out.usage
            .bounds
            .iter()
            .filter(|(name, _)| name.starts_with("dispatch_"))
            .map(|(_, b)| field(b))
            .sum::<u64>()
    };
    let performed = u64::from(TABLES) * 1025;
    let (accounted, stated) = (row(|b| b.used), row(|b| b.limit));
    assert_eq!(
        accounted, performed,
        "every dispatch-slot read is accounted: {:?}",
        out.usage.bounds
    );
    assert!(
        performed <= stated,
        "{performed} slot reads beyond the stated allowance {stated}"
    );
}

/// X86-BOUNDS-a (review LOW 1): the guard search itself stops at a cancel.
/// One block of the shape above, against a probe that answers `true` at its
/// first ask and a stride that asks at every tick: the first decode's tick
/// sees the cancel, the search is `Err`, and nothing is decoded after it
/// (one unit ticked). Without a probe the same search is `Ok(None)` after
/// its 820 decodes.
#[test]
fn x86_bounds_a_a_cancelled_guard_search_is_err_and_decodes_nothing_more() {
    let mut f = Fixture::new();
    f.put(0x1040, &[0x90; 40]);
    f.put(0x1068, &[0x77, 0x09, 0x8b, 0x04, 0x85]);
    f.ptr(0x106d, 0x3100);
    f.put(0x1071, &[0xff, 0xe0]);
    let image = f.image(true);
    let never = Checkpoint::never();
    let mut sites = Sites::over(&image, &never);
    sites.fill(
        relocation_blocks(&image).unwrap().0,
        &mut never.stride(cancel::PER_ITEM),
    );
    assert!(sites.contains(&0x106d));
    let mut whole = never.stride(1);
    assert_eq!(
        reg_switch::guard(
            &image,
            &sites,
            0x1071,
            MAX_X86_JUMP_TABLE_ENTRIES,
            &mut whole
        ),
        Ok(None)
    );
    assert_eq!(
        whole.units, 820,
        "the jmp and 2 + 3 + ... + 40 window decodes"
    );
    let probe = cancelling_after(0);
    let checkpoint = Checkpoint::new(Some(&probe));
    let mut stride = checkpoint.stride(1);
    assert_eq!(
        reg_switch::guard(
            &image,
            &sites,
            0x1071,
            MAX_X86_JUMP_TABLE_ENTRIES,
            &mut stride
        ),
        Err(())
    );
    assert_eq!(stride.units, 1, "nothing is decoded after the cancel");
}

/// Task X86-BOUNDS-M2 (adversarial review C, Medium 2, remedy (a)): the
/// production-only work bounds follow the executable bytes the image backs,
/// not the code its headers declare. `.text` holds 0x400 bytes and declares
/// 16 MiB, so the shared decode budget is `4 * 16 MiB + 1 MiB`, unchanged,
/// while every work bound is taken over the held basis `20 * backed +
/// 1.5 MiB` (`limits::x86_held_basis`). The control, an image that holds
/// the code it declares, gets the smaller of its budget and held terms
/// (`limits::x86_work_limit`), and since task X86-DUMP-BOUNDS no limit of
/// either image is below what M2's single `k`s over `min(budget, held)`
/// gave.
#[test]
fn x86_bounds_m2_production_work_bounds_follow_the_backed_bytes() {
    use crate::limits::{
        MAX_X86_DISCOVERY_VISITS, MAX_X86_RELATION_ENTRIES, MAX_X86_RELATION_VISITS,
        X86_DISCOVERY_VISITS_PER_64_BUDGET_BYTES, X86_DISCOVERY_VISITS_PER_64_HELD_BYTES,
        X86_DISPATCH_SLOTS_PER_64_BUDGET_BYTES, X86_DISPATCH_SLOTS_PER_64_HELD_BYTES,
        X86_PROPOSALS_PER_64_BUDGET_BYTES, X86_PROPOSALS_PER_64_HELD_BYTES,
        X86_RELATION_ENTRIES_PER_64_BUDGET_BYTES, X86_RELATION_ENTRIES_PER_64_HELD_BYTES,
        X86_RELATION_VISITS_PER_64_BUDGET_BYTES, X86_RELATION_VISITS_PER_64_HELD_BYTES,
        x86_held_basis, x86_relative_limit, x86_work_limit,
    };
    const DECLARED: u32 = 16 << 20;
    let limits = |work: &Work| {
        [
            work.instruction_limit,
            work.relation_limit,
            work.entry_limit,
            work.proposal_limit,
            work.slot_limit,
        ]
    };
    let rows = [
        (
            MAX_X86_DISCOVERY_VISITS,
            X86_DISCOVERY_VISITS_PER_64_BUDGET_BYTES,
            X86_DISCOVERY_VISITS_PER_64_HELD_BYTES,
        ),
        (
            MAX_X86_RELATION_VISITS,
            X86_RELATION_VISITS_PER_64_BUDGET_BYTES,
            X86_RELATION_VISITS_PER_64_HELD_BYTES,
        ),
        (
            MAX_X86_RELATION_ENTRIES,
            X86_RELATION_ENTRIES_PER_64_BUDGET_BYTES,
            X86_RELATION_ENTRIES_PER_64_HELD_BYTES,
        ),
        (
            u64::MAX,
            X86_PROPOSALS_PER_64_BUDGET_BYTES,
            X86_PROPOSALS_PER_64_HELD_BYTES,
        ),
        (
            u64::MAX,
            X86_DISPATCH_SLOTS_PER_64_BUDGET_BYTES,
            X86_DISPATCH_SLOTS_PER_64_HELD_BYTES,
        ),
    ];
    let held =
        |backed: u64| rows.map(|(cap, _, k)| x86_relative_limit(cap, k, x86_held_basis(backed)));
    let over = |byte_limit: u64, backed: u64| {
        rows.map(|(cap, budget, held)| x86_work_limit(cap, budget, held, byte_limit, backed))
    };
    // M2's limits: one `k` per row over `min(budget, held)`, with M2's caps.
    let m2 = |byte_limit: u64, backed: u64| {
        let basis = byte_limit.min(x86_held_basis(backed));
        [
            x86_relative_limit(333_000_000, 80, basis),
            x86_relative_limit(282_000_000, 68, basis),
            x86_relative_limit(70_000_000, 17, basis),
            x86_relative_limit(u64::MAX, 4, basis),
            x86_relative_limit(u64::MAX, 1, basis),
        ]
    };
    let not_below_m2 = |work: &Work, byte_limit: u64| {
        for (now, then) in limits(work).iter().zip(m2(byte_limit, work.backed.bytes)) {
            assert!(*now >= then, "a limit fell below M2's: {now} < {then}");
        }
    };
    let mut code = vec![0xcc; 0x400];
    code[0] = 0xc3;
    let data_rva = 0x1000 + DECLARED;
    let mut file = test_image::build_file(
        false,
        &[
            (".text", 0x1000, test_image::CODE, code.clone()),
            (".rdata", data_rva, test_image::RDATA, vec![0; 0x10]),
        ],
        &[],
        0x1000,
    );
    // `.text`'s VirtualSize: a PE32 section table starts at 0x58 + 0xE0.
    let table = 0x58 + 0xE0;
    file[table + 8..table + 12].copy_from_slice(&DECLARED.to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let budget = Budget::for_image(&image);
    assert_eq!(budget.byte_limit, 4 * u64::from(DECLARED) + (1 << 20));
    let work = Work::for_image(&image, budget.byte_limit);
    assert_eq!(work.backed.bytes, 0x400);
    assert_eq!(
        limits(&work),
        held(0x400),
        "the work bounds follow the 0x400 backed bytes, not the declared 16 MiB"
    );
    assert_eq!(x86_held_basis(0x400), 20 * 0x400 + (3 << 19));
    assert!(
        work.instruction_limit
            < x86_relative_limit(MAX_X86_DISCOVERY_VISITS, 80, budget.byte_limit)
    );
    assert_eq!(work.instruction_limit, 25 * 0x400 + 1_966_080);
    assert_eq!(work.relation_limit, 71 * 0x400 + 0x400 / 4 + 5_603_328);
    not_below_m2(&work, budget.byte_limit);
    // The control: the same code, held as declared.
    let honest = test_image::build(
        false,
        &[
            (".text", 0x1000, test_image::CODE, code),
            (".rdata", 0x2000, test_image::RDATA, vec![0; 0x10]),
        ],
        &[],
        0x1000,
    );
    let budget = Budget::for_image(&honest);
    let work = Work::for_image(&honest, budget.byte_limit);
    assert!(work.backed.bytes >= 0x400);
    assert_eq!(limits(&work), over(budget.byte_limit, work.backed.bytes));
    not_below_m2(&work, budget.byte_limit);
}

/// Task X86-BOUNDS-M2 (adversarial review C, Low 1): the pre-read charges
/// one relation unit per slot iteration, as `dispatch` does, so its replay
/// of cached slots is work a bound sees. Eight relocated `jmp
/// [eax*4+0x4000]` sites name one table of 1,024 code pointers, and no walk
/// reaches them, so only the pre-read reads the table: once, then seven
/// replays. Against the same image with one site, at least 7 * 1,024 more
/// relation units must be taken; and a relation-visit bound of three
/// tables' worth is the named local cut, before any round.
#[test]
fn x86_bounds_m2_the_pre_read_replay_is_charged_to_the_relation_bound() {
    const SITES: u32 = 8;
    let shape = |sites: u32| {
        let mut f = Fixture::new();
        f.data.resize(0x2000, 0);
        f.put(0x1000, &[0xc3]);
        for k in 0..sites {
            f.put(0x1100 + 16 * k, &[0xff, 0x24, 0x85]);
            f.ptr(0x1103 + 16 * k, 0x4000);
        }
        for n in 0..1024 {
            f.ptr(0x4000 + 4 * n, 0x1400);
        }
        f.put(0x1400, &[0xc3]);
        f.image(true)
    };
    let run = |image: &PeImage, work: Work| {
        let work = Rc::new(work);
        let out = discover_with_work(
            image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        );
        (out, work)
    };
    let production = |image: &PeImage| Work::for_image(image, Budget::for_image(image).byte_limit);
    let one = shape(1);
    let many = shape(SITES);
    let (_, w1) = run(&one, production(&one));
    let (out, w8) = run(&many, production(&many));
    assert!(!w8.cut.get());
    assert_eq!(out.usage.bounds["dispatch_slot_reads"].used, 1024);
    let added = w8.relations.get() - w1.relations.get();
    assert!(
        added >= u64::from(SITES - 1) * 1024,
        "seven replays of a 1,024-slot table added {added} relation units"
    );
    let (out, work) = run(
        &many,
        Work {
            relation_limit: 3 * 1024,
            ..production(&many)
        },
    );
    assert!(work.relation_cut.get() && work.cut.get());
    assert!(out.usage.bounds["relation_visits"].bound);
    assert_eq!(out.usage.bounds["promotion_rounds"].used, 0);
}

/// Task X86-L1B-L3 (X86-BOUNDS-M2, Open: the same class as Low 1): the
/// register-switch pre-read charges one relation unit per slot iteration in
/// each of its two loops, the guard's slot read (`reg_switch`) and the
/// publication (`read_reg_switch_early`), as `dispatch` does, so a replay of
/// cached slots is work a bound sees. Eight relocated register switches,
/// `mov eax,[esp+4]; cmp eax,1023; ja +9; mov eax,[eax*4+0x4000]; jmp eax`,
/// name one table of 1,024 code pointers, and no walk reaches them, so only
/// the pre-read reads the table: once, then seven replays. Against the same
/// image with one switch, exactly 7 * 2 * 1,024 more relation units are
/// taken (0 before this task); and a relation-visit bound of three tables'
/// worth is the named local cut, before any round.
#[test]
fn x86_l1b_the_register_switch_pre_read_replay_is_charged_to_the_relation_bound() {
    const SITES: u32 = 8;
    let shape = |sites: u32| {
        let mut f = Fixture::new();
        f.data.resize(0x2000, 0);
        f.put(0x1000, &[0xc3]);
        for k in 0..sites {
            let at = 0x1100 + 32 * k;
            f.put(
                at,
                &[
                    0x8b, 0x44, 0x24, 0x04, 0x3d, 0xff, 0x03, 0x00, 0x00, 0x77, 0x09, 0x8b, 0x04,
                    0x85,
                ],
            );
            f.ptr(at + 14, 0x4000);
            f.put(at + 18, &[0xff, 0xe0, 0xc3]);
        }
        for n in 0..1024 {
            f.ptr(0x4000 + 4 * n, 0x1400);
        }
        f.put(0x1400, &[0xc3]);
        f.image(true)
    };
    let run = |image: &PeImage, work: Work| {
        let work = Rc::new(work);
        let out = discover_with_work(
            image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        );
        (out, work)
    };
    let production = |image: &PeImage| Work::for_image(image, Budget::for_image(image).byte_limit);
    let one = shape(1);
    let many = shape(SITES);
    let (out, w1) = run(&one, production(&one));
    assert!(!w1.cut.get());
    assert_eq!(
        reason(&out, 0x1400),
        Some(Reason::Data),
        "the switch's slots are table slots: {:?}",
        out.candidates
    );
    let (out, w8) = run(&many, production(&many));
    assert!(!w8.cut.get());
    assert_eq!(out.usage.bounds["dispatch_slot_reads"].used, 1024);
    let added = w8.relations.get() - w1.relations.get();
    assert_eq!(
        added,
        u64::from(SITES - 1) * 2 * 1024,
        "seven replays of a 1,024-slot register-switch table added {added} relation units"
    );
    let (out, work) = run(
        &many,
        Work {
            relation_limit: 3 * 1024,
            ..production(&many)
        },
    );
    assert!(work.relation_cut.get() && work.cut.get());
    assert!(out.usage.bounds["relation_visits"].bound);
    assert_eq!(out.usage.bounds["promotion_rounds"].used, 0);
}

/// Task X86-DUMP-BOUNDS fix 3: the shared decode allowance can run out with
/// every walk made, in an auxiliary decode or at a walk's last instruction,
/// so the row `decode_bytes` is bound and no walk was refused. That is a cut
/// too: `PE0115` says so, where before only `PE0370`'s figures showed it.
#[test]
fn a_decode_allowance_spent_with_every_walk_made_is_degraded() {
    let mut f = Fixture::new();
    f.branch(0x1000, 0xe8, 0x1200);
    f.put(0x1005, &[0xc3]);
    f.put(0x1200, &[0x90; 100]);
    f.put(0x1264, &[0xc3]);
    let mut quiet = 0;
    for bytes in 15..200 {
        let out = compare_lab(&f, &[0x1000], Some(bytes), 0);
        let ceiling = out.diagnostics.by_code("PE0115");
        if out.usage.bounds["decode_bytes"].bound
            && ceiling
                .iter()
                .any(|d| d.message.contains(", 0 walk(s) not made"))
        {
            assert!(
                ceiling[0]
                    .message
                    .contains("ran out with the work unfinished"),
                "{}",
                ceiling[0].message
            );
            quiet += 1;
        }
    }
    assert!(quiet > 0, "no budget reached the case");
}

/// Task X86-DUMP-BOUNDS fix 3: an EH4 table has no count, so a read that
/// reached the 64 records may be short, and the row says so. `PE0115` carries
/// it to a consumer without a trace; `PE0372` stays a parser's refusal or the
/// spent allowance.
#[test]
fn an_eh4_table_at_its_record_ceiling_is_degraded() {
    let mut f = Fixture::new();
    f.push(0x1000, 0x3000);
    f.branch(0x1005, 0xe8, 0x1700);
    f.branch(0x100a, 0xe8, 0x1400);
    f.put(0x100f, &[0xc3]);
    f.put(0x1700, &[0x64, 0xa1, 0, 0, 0, 0, 0xc3]);
    f.put(0x1400, &[0xc3]);
    for n in 0..64 {
        f.word(0x3010 + 12 * n, 0xffff_fffe);
        f.ptr(0x3018 + 12 * n, 0x1400);
    }
    let out = compare_lab(&f, &[0x1000], None, 0);
    assert!(out.usage.bounds["eh4_records_per_table"].bound);
    let ceiling = &out.diagnostics.by_code("PE0115")[0].message;
    assert!(
        ceiling.contains("reached MAX_X86_SCOPE_RECORDS"),
        "{ceiling}"
    );
}

/// Fallback A+: the scale multiplies every work limit as a set, and leaves
/// what bounds memory where it is. A scale of one, and of less, is the
/// default.
#[test]
fn the_work_scale_multiplies_the_work_limits_and_no_memory_ceiling() {
    let image = shared_block_image(4000);
    let bytes = Budget::for_image(&image).byte_limit;
    let rows = |w: &Work| {
        [
            w.instruction_limit,
            w.relation_limit,
            w.entry_limit,
            w.proposal_limit,
            w.slot_limit,
        ]
    };
    let memory = |w: &Work| (w.held_limit, w.cache_entry_limit, w.cache_page_limit);
    let plain = Work::for_image(&image, bytes);
    for one in [0, 1] {
        let same = Work::for_image(&image, bytes).scaled(one);
        assert_eq!(
            (rows(&same), memory(&same), same.scale),
            (rows(&plain), memory(&plain), 1)
        );
    }
    let scale = crate::limits::MAX_X86_WORK_SCALE;
    let most = Work::for_image(&image, bytes).scaled(scale);
    assert_eq!(rows(&most), rows(&plain).map(|l| l * u64::from(scale)));
    assert_eq!(memory(&most), memory(&plain));
}

/// Task X86-DUMP-BOUNDS fix round 6, review finding 4: R4's pass answers a
/// cancel by its own ask, past its stride, with no other site's ask to lean
/// on: the probe says yes only when R4's stride asks. Without the pass's ask
/// the build finishes uncancelled, whatever the other strides do.
#[test]
fn the_r4_pass_stops_on_its_own_ask_past_its_stride() {
    let leaves = 4 * crate::cancel::PER_READ;
    let mut f = Fixture::new();
    for n in 0..leaves {
        f.branch(0x1000 + 5 * n, 0xe8, 0x1800 + 2 * n);
        f.put(0x1800 + 2 * n, &[0x90, 0xc3]);
    }
    f.put(0x1000 + 5 * leaves, &[0xc3]);
    let image = f.image(true);
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = asked.clone();
    let probe: crate::cancel::CancelProbe = std::sync::Arc::new(move || {
        let own = r4::OWN_ASK.get();
        if own {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        own
    });
    let checkpoint = Checkpoint::new(Some(&probe));
    let mut budget = Budget::for_image(&image);
    let work = Work::for_image(&image, budget.byte_limit);
    drop(discover_with_work(
        &image,
        &BTreeSet::from([0x1000]),
        &mut budget,
        &checkpoint,
        false,
        Rc::new(work),
        0,
    ));
    assert!(checkpoint.was_cancelled(), "R4's stride never asked");
    assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// Fallback A+: the SCC allowance is in the set. `pairs` mutual pairs spend
/// it at the default, and a scaled run finishes what the default was cut at.
#[test]
fn a_scaled_run_goes_past_the_scc_allowance_and_a_cut_stays_degraded() {
    let pairs = 25;
    let mut f = Fixture::new();
    for n in 0..pairs {
        let at = 0x1400 + 16 * n;
        f.branch(0x1000 + 10 * n, 0xe8, at);
        f.branch(0x1005 + 10 * n, 0xe8, at + 8);
        f.put(at, &[0x75, 6, 0xc3]);
        f.put(at + 8, &[0x75, 0xf6, 0xc3]);
    }
    f.put(0x1000 + 10 * pairs, &[0xc3]);
    let image = f.image(true);
    let run = |scale| {
        let mut budget = Budget::for_image(&image);
        let work = Work::for_image(&image, budget.byte_limit).scaled(scale);
        discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut budget,
            &Checkpoint::never(),
            false,
            Rc::new(work),
            0,
        )
    };
    let default = run(1);
    assert!(default.usage.bounds["scc_work"].bound);
    every_cut_is_degraded(&default);
    let message = &default.diagnostics.by_code("PE0115")[0].message;
    assert!(message.contains("(32*(V+E+1)), cut=true"), "{message}");
    let scaled = run(8);
    assert_eq!(scaled.usage.work_scale, 8);
    assert!(!scaled.usage.bounds["scc_work"].bound);
    assert!(scaled.usage.bounds["scc_work"].used > default.usage.bounds["scc_work"].limit);
    assert!(scaled.accepted.len() > default.accepted.len());
    assert!(scaled.diagnostics.by_code("PE0115").is_empty());
    let summary = &scaled.diagnostics.by_code("PE0370")[0].message;
    assert!(summary.contains("caller work scale=8"), "{summary}");
    assert!(
        !default.diagnostics.by_code("PE0370")[0]
            .message
            .contains("work scale")
    );
}

/// Fallback A+: the H1 shape at the maximum scale. It is cut at the default
/// and runs to its end at the scale. Then the same run under a small
/// retained-bytes ceiling: the scale does not lift it, the run refuses by
/// name, and it holds no more than the ceiling.
#[test]
fn the_hostile_shared_block_at_the_maximum_scale_stops_at_the_retained_ceiling() {
    let image = shared_block_image(200);
    let scale = crate::limits::MAX_X86_WORK_SCALE;
    let run = |work: Work| {
        let work = Rc::new(work);
        let out = discover_with_work(
            &image,
            &BTreeSet::from([0x1000]),
            &mut Budget::for_image(&image),
            &Checkpoint::never(),
            false,
            work.clone(),
            0,
        );
        (out, work)
    };
    let bytes = Budget::for_image(&image).byte_limit;
    let (out, default) = run(Work::for_image(&image, bytes));
    assert!(default.instruction_cut.get());
    every_cut_is_degraded(&out);
    let (out, whole) = run(Work::for_image(&image, bytes).scaled(scale));
    assert!(!whole.cut.get());
    assert!(whole.instructions.get() > default.instruction_limit);
    assert!(whole.instructions.get() < whole.instruction_limit);
    assert!(out.usage.bounds["retained_bytes"].used <= whole.held_limit);
    assert!(out.diagnostics.by_code("PE0115").is_empty());
    let ceiling = whole.held_peak.get() / 2;
    let (out, held) = run(Work {
        held_limit: ceiling,
        ..Work::for_image(&image, bytes).scaled(scale)
    });
    assert!(held.held_cut.get() && !held.instruction_cut.get());
    let row = &out.usage.bounds["retained_bytes"];
    assert!(row.bound && row.used <= ceiling && row.limit == ceiling);
    every_cut_is_degraded(&out);
    let summary = &out.diagnostics.by_code("PE0370")[0].message;
    assert!(
        summary.contains(&format!("MAX_X86_RETAINED_BYTES={ceiling}: peak"))
            && summary.contains("caller work scale=64"),
        "{summary}"
    );
}
