//! The emulation certificates (task K3d): x64 images laid by hand whose
//! CRT functions are local — a static CRT's shape — each run in the
//! sandbox: one test per outcome and per code, the switch that turns them
//! off, and the budget.

use super::*;
use crate::diagnostics::{
    CRT_TABLE_BOUNDS_DISAGREE, CRT_WRAPPER_UNCERTIFIED, DATA_MAP_CEILING, Severity,
};
use crate::limits::{MAX_CERTIFICATE_STEPS, MAX_CRT_SHAPE_WORDS_PER_IMAGE, MAX_CRT_TABLE_SLOTS};

/// `.rdata` offsets: the `__xc` table's brackets and its one slot.
const XC_A: u32 = 0x2100;
const XC_Z: u32 = 0x2110;
/// A function's first byte: a `ret` (the table's initializer).
const ENTRY: u32 = 0x1040;
/// The consumer call (the entry point).
const CALLS: u32 = 0x1100;
/// The local function the call reaches.
const WALKER: u32 = 0x1200;

const XC: &[(u32, u32, &str)] = &[
    (XC_A, 8, ".CRT$XCA"),
    (0x2108, 8, ".CRT$XCU"),
    (XC_Z, 8, ".CRT$XCZ"),
];

/// `_initterm`: `[first, last)` forwards, every non-null slot called.
const INITTERM: &[u8] = &[
    0x48, 0x39, 0xD1, // cmp rcx, rdx
    0x74, 0x25, // je done
    0x53, // push rbx
    0x57, // push rdi
    0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
    0x48, 0x89, 0xCB, // mov rbx, rcx
    0x48, 0x89, 0xD7, // mov rdi, rdx
    0x48, 0x8B, 0x03, // loop: mov rax, [rbx]
    0x48, 0x85, 0xC0, // test rax, rax
    0x74, 0x02, // je skip
    0xFF, 0xD0, // call rax
    0x48, 0x83, 0xC3, 0x08, // skip: add rbx, 8
    0x48, 0x39, 0xFB, // cmp rbx, rdi
    0x75, 0xED, // jne loop
    0x48, 0x83, 0xC4, 0x28, // add rsp, 28h
    0x5F, // pop rdi
    0x5B, // pop rbx
    0xC3, // done: ret
];

/// `_initterm_e`: the same walk, returning the first non-zero result.
const INITTERM_E: &[u8] = &[
    0x31, 0xC0, // xor eax, eax
    0x48, 0x39, 0xD1, // cmp rcx, rdx
    0x74, 0x2B, // je done
    0x53, 0x57, // push rbx; push rdi
    0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
    0x48, 0x89, 0xCB, // mov rbx, rcx
    0x48, 0x89, 0xD7, // mov rdi, rdx
    0x48, 0x8B, 0x03, // loop: mov rax, [rbx]
    0x48, 0x85, 0xC0, // test rax, rax
    0x74, 0x06, // je skip
    0xFF, 0xD0, // call rax
    0x85, 0xC0, // test eax, eax
    0x75, 0x0B, // jne out
    0x48, 0x83, 0xC3, 0x08, // skip: add rbx, 8
    0x48, 0x39, 0xFB, // cmp rbx, rdi
    0x75, 0xE9, // jne loop
    0x31, 0xC0, // xor eax, eax
    0x48, 0x83, 0xC4, 0x28, // out: add rsp, 28h
    0x5F, 0x5B, // pop rdi; pop rbx
    0xC3, // done: ret
];

/// Calls every slot, last to first.
const BACKWARDS: &[u8] = &[
    0x48, 0x39, 0xD1, // cmp rcx, rdx
    0x74, 0x28, // je done
    0x53, 0x57, // push rbx; push rdi
    0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
    0x48, 0x89, 0xCF, // mov rdi, rcx
    0x48, 0x8D, 0x5A, 0xF8, // lea rbx, [rdx-8]
    0x48, 0x8B, 0x03, // loop: mov rax, [rbx]
    0x48, 0x85, 0xC0, // test rax, rax
    0x74, 0x02, // je skip
    0xFF, 0xD0, // call rax
    0x48, 0x39, 0xFB, // skip: cmp rbx, rdi
    0x74, 0x06, // je out
    0x48, 0x83, 0xEB, 0x08, // sub rbx, 8
    0xEB, 0xEB, // jmp loop
    0x48, 0x83, 0xC4, 0x28, // out: add rsp, 28h
    0x5F, 0x5B, // pop rdi; pop rbx
    0xC3, // done: ret
];

/// Calls every other slot.
const SKIPPING: &[u8] = &[
    0x48, 0x39, 0xD1, // cmp rcx, rdx
    0x74, 0x25, // je done
    0x53, 0x57, // push rbx; push rdi
    0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
    0x48, 0x89, 0xCB, // mov rbx, rcx
    0x48, 0x89, 0xD7, // mov rdi, rdx
    0x48, 0x8B, 0x03, // loop: mov rax, [rbx]
    0x48, 0x85, 0xC0, // test rax, rax
    0x74, 0x02, // je skip
    0xFF, 0xD0, // call rax
    0x48, 0x83, 0xC3, 0x10, // skip: add rbx, 16
    0x48, 0x39, 0xFB, // cmp rbx, rdi
    0x72, 0xED, // jb loop
    0x48, 0x83, 0xC4, 0x28, // add rsp, 28h
    0x5F, 0x5B, // pop rdi; pop rbx
    0xC3, // done: ret
];

/// `jmp $`.
const FOREVER: &[u8] = &[0xEB, 0xFE];

fn rel(target: u32, next: u32) -> [u8; 4] {
    ((i64::from(target) - i64::from(next)) as i32).to_le_bytes()
}

/// A debug directory at `.rdata` 0x180 whose POGO payload (at 0x200)
/// records `groups`; its directory entry.
fn with_pogo(rdata: &mut Vec<u8>, groups: &[(u32, u32, &str)]) -> (usize, u32, u32) {
    let payload = pogo(groups);
    let mut debug = [0u8; 28];
    debug[12..16].copy_from_slice(&13u32.to_le_bytes());
    debug[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    debug[20..24].copy_from_slice(&0x2200u32.to_le_bytes());
    put(rdata, 0x180, &debug);
    put(rdata, 0x200, &payload);
    (6, 0x2180, 28)
}

/// A static-CRT x64 image: no import; at [`CALLS`] `lea rcx, [__xc_a];
/// lea rdx, [__xc_z]; call WALKER`; `walker` at [`WALKER`]; the `__xc`
/// table holding [`ENTRY`]; and, when `groups` is given, its POGO record.
fn static_image(walker: &[u8], groups: Option<&[(u32, u32, &str)]>) -> PeImage {
    static_image_calling(walker, groups, (XC_A, XC_Z))
}

/// Another null-bracketed table of one function pointer, no `.CRT$` group.
const OTHER_A: u32 = 0x2140;
const OTHER_Z: u32 = 0x2150;

/// [`static_image`] whose call passes `(first, last)`; the image also
/// holds the table [`OTHER_A`]..[`OTHER_Z`].
fn static_image_calling(
    walker: &[u8],
    groups: Option<&[(u32, u32, &str)]>,
    bounds: (u32, u32),
) -> PeImage {
    PeImage::load(&static_file(walker, groups, bounds)).expect("the test image loads")
}

/// [`static_image_calling`]'s file bytes, for a test that edits the
/// headers first (`ImageBase` is at `OPTIONAL_HEADER + 24`).
fn static_file(
    walker: &[u8],
    groups: Option<&[(u32, u32, &str)]>,
    (first, last): (u32, u32),
) -> Vec<u8> {
    let mut code = vec![0xC3u8; 0x200];
    let mut call = vec![0x48, 0x8D, 0x0D];
    call.extend_from_slice(&rel(first, CALLS + 7));
    call.extend_from_slice(&[0x48, 0x8D, 0x15]);
    call.extend_from_slice(&rel(last, CALLS + 14));
    call.push(0xE8);
    call.extend_from_slice(&rel(WALKER, CALLS + 19));
    put(&mut code, (CALLS - 0x1000) as usize, &call);
    put(&mut code, (WALKER - 0x1000) as usize, walker);
    let mut rdata = Vec::new();
    put(&mut rdata, 0x108, &(BASE + u64::from(ENTRY)).to_le_bytes());
    put(&mut rdata, 0x110, &[0; 8]);
    put(&mut rdata, 0x148, &(BASE + u64::from(ENTRY)).to_le_bytes());
    put(&mut rdata, 0x150, &[0; 8]);
    let mut directories = Vec::new();
    if let Some(groups) = groups {
        directories.push(with_pogo(&mut rdata, groups));
    }
    rdata.resize(0x300, 0);
    test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &directories,
        CALLS,
    )
}

/// [`static_image`] loaded at `base`, its header saying so.
fn static_image_based(base: u64) -> Option<PeImage> {
    static_image_based_walking(INITTERM, base)
}

/// [`static_image_based`] with `walker` at [`WALKER`].
fn static_image_based_walking(walker: &[u8], base: u64) -> Option<PeImage> {
    let mut file = static_file(walker, Some(XC), (XC_A, XC_Z));
    let at = test_image::OPTIONAL_HEADER + 24;
    file[at..at + 8].copy_from_slice(&base.to_le_bytes());
    // The table's slot names the initializer at the new base (`.rdata`,
    // the second section, at its PointerToRawData).
    let raw = test_image::SECTION_TABLE + 40 + 20;
    let rdata = u32::from_le_bytes(file[raw..raw + 4].try_into().expect("4 bytes")) as usize;
    let slot = rdata + 0x108;
    file[slot..slot + 8].copy_from_slice(&base.wrapping_add(u64::from(ENTRY)).to_le_bytes());
    PeImage::load(&file).ok()
}

// ===========================================================================
// Hostile arithmetic: a panic is never an answer
// ===========================================================================

#[test]
fn an_image_at_the_top_of_the_address_space_does_not_overflow_the_sandbox() {
    // `base + SizeOfImage` fits (the loader holds it), but the sandbox's
    // own pages cannot go above it.
    let image = static_image_based(0xFFFF_FFFF_FFFF_0000).expect("loads");
    let map = map_with(&image, true);
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc from POGO");
    let certified = rules(xc).contains(&"crt.emulation-certificate");
    assert!(
        certified || !uncertified(&map).is_empty(),
        "either certified or refused with a code: {}",
        map.diagnostics()
    );
}

#[test]
fn an_image_base_off_a_page_boundary_does_not_underflow_the_paging() {
    // A memory door may hand any base in; the image's first page then
    // starts below the base.
    let Some(image) = static_image_based(0x1_4000_0800) else {
        // A loader that refuses the base leaves nothing to page.
        return;
    };
    let map = map_with(&image, true);
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc from POGO");
    let certified = rules(xc).contains(&"crt.emulation-certificate");
    assert!(
        certified || !uncertified(&map).is_empty(),
        "either certified or refused with a code: {}",
        map.diagnostics()
    );
}

#[test]
fn pe0250_an_image_page_below_the_image_base_is_a_note_not_a_panic() {
    // The walker reads the image's first byte before it walks: with the base
    // off a page boundary, that byte's page starts below the base, and its
    // RVA is a subtraction below zero.
    let mut walker = vec![0x8A, 0x05]; // mov al, [rip + disp32]
    walker.extend_from_slice(&rel(0, WALKER + 6));
    walker.extend_from_slice(INITTERM);
    let image =
        static_image_based_walking(&walker, 0x1_4000_0800).expect("the loader takes the base");
    let map = map_with(&image, true);
    let found: Vec<_> = map.diagnostics().by_code(CRT_WRAPPER_UNCERTIFIED);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert_eq!(found[0].severity, Severity::Note, "{}", found[0].message);
    assert!(
        found[0]
            .message
            .contains("the image page's RVA (the page below ImageBase) cannot be computed: 0x140000000 - 0x140000800"),
        "{}",
        found[0].message
    );
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc from POGO");
    assert!(!rules(xc).contains(&"crt.emulation-certificate"));
}

fn map_with(image: &PeImage, certificates: bool) -> DataMap {
    build(
        &ParsedImage::new(image),
        &DataMapInputs::new(),
        &DataMapOptions::new().emulation_certificates(certificates),
        &Ceilings::default(),
        ValueOrigin::File,
        &Checkpoint::never(),
    )
    .expect("no probe")
}

fn table(map: &DataMap, kind: CrtTableKind) -> Option<&CrtTable> {
    map.crt_tables().found.iter().find(|t| t.kind == kind)
}

fn rules(table: &CrtTable) -> Vec<&'static str> {
    table.proofs.iter().map(ProofStep::rule_id).collect()
}

fn uncertified(map: &DataMap) -> Vec<String> {
    map.diagnostics()
        .by_code(CRT_WRAPPER_UNCERTIFIED)
        .iter()
        .map(|f| f.message.clone())
        .collect()
}

// ===========================================================================
// `_initterm` and `_initterm_e`
// ===========================================================================

#[test]
fn a_local_initterm_is_certified_and_its_call_makes_the_table_proven() {
    let map = map_with(&static_image(INITTERM, Some(XC)), true);
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc");
    assert_eq!(
        (xc.start, xc.end, xc.tier.clone()),
        (XC_A, XC_Z, Tier::Proven)
    );
    assert_eq!(
        rules(xc),
        vec![
            "data.pogo-group",
            "data.pogo-group",
            "crt.emulation-certificate",
            "crt.bracket"
        ]
    );
    let ProofStep::CrtEmulationCertificate {
        function,
        role,
        site,
        table: bounds,
        steps,
    } = &xc.proofs[2]
    else {
        panic!("{:?}", xc.proofs[2]);
    };
    assert_eq!(*function, BASE + u64::from(WALKER));
    assert_eq!(role, "_initterm");
    assert_eq!(*site, Some(BASE + u64::from(CALLS) + 14));
    assert_eq!(*bounds, Some((XC_A, XC_Z)));
    assert!(*steps > 0 && *steps < MAX_CERTIFICATE_STEPS, "{steps}");
    let wrappers: Vec<_> = map
        .crt_tables()
        .wrappers
        .iter()
        .map(|w| (w.function, w.role, w.tier.clone()))
        .collect();
    assert_eq!(
        wrappers,
        vec![(WALKER, CrtWrapperRole::Initterm, Tier::Inferred)]
    );
    assert!(uncertified(&map).is_empty(), "{}", map.diagnostics());
    assert_eq!(map.status(), &DataMapStatus::Complete);
    // The item the arbiter made carries the tier too.
    let item = map.innermost_at(0x2108).expect("the table's item");
    assert_eq!(
        (&item.kind, item.tier.clone()),
        (&ItemKind::CrtTable(CrtTableKind::CxxInit), Tier::Proven)
    );
}

#[test]
fn a_local_initterm_e_is_told_apart_by_its_stop_on_a_non_zero_return() {
    // No POGO record: the certified consumer and the brackets, and the
    // role names the kind (`_initterm_e` walks `__xi`).
    let map = map_with(&static_image(INITTERM_E, None), true);
    let xi = table(&map, CrtTableKind::CInit).expect("__xi from the certified call");
    assert_eq!((xi.start, xi.end), (XC_A, XC_Z));
    assert_eq!(xi.tier, Tier::Inferred);
    assert_eq!(rules(xi), vec!["crt.emulation-certificate", "crt.bracket"]);
    assert_eq!(map.crt_tables().wrappers[0].role, CrtWrapperRole::InittermE);
    assert!(table(&map, CrtTableKind::CxxInit).is_none());
}

#[test]
fn a_certified_walker_of_a_table_no_crt_group_names_is_unclassified_not_xc() {
    // The image's own walker of its own callback table behaves as
    // `_initterm`: with a POGO record that names `__xc` elsewhere, its
    // table takes no kind, and `__xc` is not disputed.
    let image = static_image_calling(INITTERM, Some(XC), (OTHER_A, OTHER_Z));
    let map = map_with(&image, true);
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc from POGO");
    assert_eq!(xc.tier, Tier::Inferred);
    let other = table(&map, CrtTableKind::Unclassified).expect("the walked table");
    assert_eq!((other.start, other.end), (OTHER_A, OTHER_Z));
    assert_eq!(
        rules(other),
        vec!["crt.emulation-certificate", "crt.bracket"]
    );
    assert!(
        map.diagnostics()
            .by_code(CRT_TABLE_BOUNDS_DISAGREE)
            .is_empty(),
        "{}",
        map.diagnostics()
    );
}

#[test]
fn pe0250_a_candidate_that_calls_the_entries_out_of_order_is_not_certified() {
    let map = map_with(&static_image(BACKWARDS, Some(XC)), true);
    let found = uncertified(&map);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(
        found[0].contains("called S2, S1, S0, not S0, S1, S2 in order"),
        "{}",
        found[0]
    );
    assert!(found[0].contains(&format!("{:#x}", BASE + u64::from(WALKER))));
    // The table keeps what the other two sources give it.
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc from POGO");
    assert_eq!(xc.tier, Tier::Inferred);
    assert!(!rules(xc).contains(&"crt.emulation-certificate"));
    assert!(map.crt_tables().wrappers.is_empty());
    let finding = &map.diagnostics().by_code(CRT_WRAPPER_UNCERTIFIED)[0];
    assert_eq!(finding.severity, Severity::Degraded);
}

#[test]
fn pe0250_a_candidate_that_skips_an_entry_is_not_certified() {
    let map = map_with(&static_image(SKIPPING, Some(XC)), true);
    let found = uncertified(&map);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(found[0].contains("called S1, S2, not S0"), "{}", found[0]);
    assert_eq!(
        table(&map, CrtTableKind::CxxInit).map(|t| t.tier.clone()),
        Some(Tier::Inferred)
    );
    assert!(map.crt_tables().wrappers.is_empty());
}

#[test]
fn pe0250_an_infinite_loop_is_refused_within_its_budget_and_the_map_is_partial() {
    let started = std::time::Instant::now();
    let map = map_with(&static_image(FOREVER, Some(XC)), true);
    let found = uncertified(&map);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(
        found[0].contains(&format!(
            "reached the budget MAX_CERTIFICATE_STEPS ({MAX_CERTIFICATE_STEPS}) at {MAX_CERTIFICATE_STEPS}"
        )),
        "{}",
        found[0]
    );
    assert!(matches!(
        map.status(),
        DataMapStatus::Partial(reasons) if reasons.contains(&PartialReason::Ceiling {
            limit: "MAX_CERTIFICATE_STEPS",
            cap: MAX_CERTIFICATE_STEPS,
            reached: MAX_CERTIFICATE_STEPS,
        })
    ));
    assert_eq!(
        table(&map, CrtTableKind::CxxInit).map(|t| t.tier.clone()),
        Some(Tier::Inferred),
        "the other sources still stand"
    );
    // The budget is instructions, not time; this is only a sanity bound.
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

#[test]
fn a_cancel_during_a_certificate_run_returns_no_map() {
    let image = static_image(FOREVER, Some(XC));
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = asked.clone();
    // Answer `true` once the certificate is running (the decode before it
    // asks a handful of times).
    let options = DataMapOptions::new().cancel(std::sync::Arc::new(move || {
        seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed) > 40
    }));
    let parsed = ParsedImage::new(&image);
    assert!(data_map(&parsed, &DataMapInputs::new(), &options).is_err());
}

// ===========================================================================
// The table-shape budget
// ===========================================================================

#[test]
fn pe0259_the_table_shape_check_stops_at_its_word_budget_and_the_map_is_partial() {
    // Twenty-four calls of a local function, each framing the same run of
    // MAX_CRT_TABLE_SLOTS null words between null brackets: unbudgeted, the
    // shape check reads 24 * (2 + 65535) words, past 1.5 Mi.
    const CALLS: u32 = 24;
    const SITE: u32 = 19;
    const WALKER_AT: u32 = 0x1800;
    const A: u32 = 0x2000;
    const Z: u32 = A + MAX_CRT_TABLE_SLOTS * 8;
    const RDATA_LEN: usize = (Z - A) as usize + 8;
    let mut code = vec![0xC3u8; 0x900];
    for i in 0..CALLS {
        let at = 0x1000 + i * SITE;
        let mut call = vec![0x48, 0x8D, 0x0D];
        call.extend_from_slice(&rel(A, at + 7));
        call.extend_from_slice(&[0x48, 0x8D, 0x15]);
        call.extend_from_slice(&rel(Z, at + 14));
        call.push(0xE8);
        call.extend_from_slice(&rel(WALKER_AT, at + 19));
        put(&mut code, (at - 0x1000) as usize, &call);
    }
    let rdata = vec![0u8; RDATA_LEN];
    let file = test_image::build_file(
        true,
        &[(".text", 0x1000, CODE, code), (".rdata", A, RDATA, rdata)],
        &[],
        0x1000,
    );
    let image = PeImage::load(&file).expect("the test image loads");
    let map = map_with(&image, true);
    let words_per_call = 2 + u64::from(MAX_CRT_TABLE_SLOTS) - 1;
    assert!(u64::from(CALLS) * words_per_call > MAX_CRT_SHAPE_WORDS_PER_IMAGE);
    let reached = match map.status() {
        DataMapStatus::Partial(reasons) => reasons.iter().find_map(|r| match r {
            PartialReason::Ceiling {
                limit: "MAX_CRT_SHAPE_WORDS_PER_IMAGE",
                cap,
                reached,
            } => Some((*cap, *reached)),
            _ => None,
        }),
        _ => None,
    };
    let Some((cap, reached)) = reached else {
        panic!(
            "the map is partial on MAX_CRT_SHAPE_WORDS_PER_IMAGE: {:?}
{}",
            map.status(),
            map.diagnostics()
        );
    };
    assert_eq!(cap, MAX_CRT_SHAPE_WORDS_PER_IMAGE);
    assert!(reached <= MAX_CRT_SHAPE_WORDS_PER_IMAGE, "{reached}");
    // Fifteen whole checks fit; the sixteenth is cut at the budget.
    assert_eq!(reached, MAX_CRT_SHAPE_WORDS_PER_IMAGE);
    let ceilings = map.diagnostics().by_code(DATA_MAP_CEILING);
    assert!(
        ceilings.iter().any(|f| f.message.contains(&format!(
            "reads at most {MAX_CRT_SHAPE_WORDS_PER_IMAGE} words per image (MAX_CRT_SHAPE_WORDS_PER_IMAGE) and reached {reached}"
        ))),
        "{}",
        map.diagnostics()
    );
}

// ===========================================================================
// The switch
// ===========================================================================

#[test]
fn certificates_off_give_the_map_without_them_unchanged() {
    // A static CRT: off, the table rests on POGO and the brackets alone,
    // as task K3c left it, and nothing is run.
    let image = static_image(INITTERM, Some(XC));
    let off = map_with(&image, false);
    let xc = table(&off, CrtTableKind::CxxInit).expect("__xc");
    assert_eq!(xc.tier, Tier::Inferred);
    assert_eq!(
        rules(xc),
        vec!["data.pogo-group", "data.pogo-group", "crt.bracket"]
    );
    assert!(off.crt_tables().wrappers.is_empty());
    assert!(uncertified(&off).is_empty());
    let search = off
        .crt_tables()
        .not_found
        .iter()
        .find(|s| s.kind == CrtTableKind::CInit)
        .expect("__xi searched");
    assert!(
        search.reasons[1].contains("imports neither `_initterm` nor `_initterm_e`"),
        "{:?}",
        search.reasons
    );
    assert!(off.walk().all(|item| {
        item.proofs
            .iter()
            .all(|p| p.rule_id() != "crt.emulation-certificate")
    }));
    // Even the budget's partial status is gone with the switch.
    let off = map_with(&static_image(FOREVER, Some(XC)), false);
    assert_eq!(off.status(), &DataMapStatus::Complete);
    // An image with nothing to certify gives one map either way.
    let tls = tls_image(Some(XL), 40);
    assert_eq!(map_with(&tls, true), map_with(&tls, false));
}

// ===========================================================================
// `__dyn_tls_init`
// ===========================================================================

/// `.rdata` offsets of the `__xd` table.
const XD_A: u32 = 0x2080;
const XD_Z: u32 = 0x2090;

/// A TLS callback that, on `DLL_THREAD_ATTACH`, walks `__xd`.
fn dyn_tls_init() -> Vec<u8> {
    let at = 0x1000u32;
    let mut code = vec![
        0x83, 0xFA, 0x02, // cmp edx, 2
        0x75, 0x2D, // jne done
        0x53, 0x57, // push rbx; push rdi
        0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
        0x48, 0x8D, 0x1D, // lea rbx, [__xd_a + 8]
    ];
    code.extend_from_slice(&rel(XD_A + 8, at + 18));
    code.extend_from_slice(&[0x48, 0x8D, 0x3D]); // lea rdi, [__xd_z]
    code.extend_from_slice(&rel(XD_Z, at + 25));
    code.extend_from_slice(&[
        0x48, 0x8B, 0x03, // loop: mov rax, [rbx]
        0x48, 0x85, 0xC0, // test rax, rax
        0x74, 0x02, // je skip
        0xFF, 0xD0, // call rax
        0x48, 0x83, 0xC3, 0x08, // skip: add rbx, 8
        0x48, 0x39, 0xFB, // cmp rbx, rdi
        0x75, 0xED, // jne loop
        0x48, 0x83, 0xC4, 0x28, // add rsp, 28h
        0x5F, 0x5B, // pop rdi; pop rbx
        0xC3, // done: ret
    ]);
    code
}

/// An x64 image with a TLS directory (`.rdata` 0x2000) whose one callback
/// is `callback` at 0x1000; its array at 0x2048 between `.CRT$XLA` and
/// `.CRT$XLZ`; the `__xd` table at [`XD_A`]..[`XD_Z`] holding [`ENTRY`].
fn xd_image(callback: &[u8]) -> PeImage {
    PeImage::load(&xd_file(callback)).expect("the test image loads")
}

/// [`xd_image`]'s file bytes.
fn xd_file(callback: &[u8]) -> Vec<u8> {
    let mut code = vec![0xC3u8; 0x60];
    put(&mut code, 0, callback);
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, &(BASE + 0x2060).to_le_bytes()); // AddressOfIndex
    put(&mut rdata, 0x18, &(BASE + 0x2048).to_le_bytes()); // AddressOfCallBacks
    put(&mut rdata, 0x48, &(BASE + 0x1000).to_le_bytes());
    put(&mut rdata, 0x88, &(BASE + u64::from(ENTRY)).to_le_bytes());
    let groups: &[(u32, u32, &str)] = &[
        (0x2040, 8, ".CRT$XLA"),
        (0x2048, 8, ".CRT$XLB"),
        (0x2050, 8, ".CRT$XLZ"),
        (XD_A, 8, ".CRT$XDA"),
        (0x2088, 8, ".CRT$XDL"),
        (XD_Z, 8, ".CRT$XDZ"),
    ];
    let mut directories = vec![(9usize, 0x2000u32, 40u32)];
    directories.push(with_pogo(&mut rdata, groups));
    rdata.resize(0x300, 0);
    test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &directories,
        0x1000,
    )
}

#[test]
fn the_tls_callback_certified_as_dyn_tls_init_makes_xd_proven() {
    let image = xd_image(&dyn_tls_init());
    let map = map_with(&image, true);
    let xd = table(&map, CrtTableKind::TlsDynamicInit).expect("__xd");
    assert_eq!(
        (xd.start, xd.end, xd.tier.clone()),
        (XD_A, XD_Z, Tier::Proven)
    );
    assert_eq!(
        rules(xd),
        vec![
            "data.pogo-group",
            "data.pogo-group",
            "crt.bracket",
            "crt.emulation-certificate"
        ]
    );
    assert_eq!(
        map.crt_tables().wrappers[0].role,
        CrtWrapperRole::DynTlsInit
    );
    // Off, `__xd` stays a candidate (task K3c).
    let off = map_with(&image, false);
    assert_eq!(
        table(&off, CrtTableKind::TlsDynamicInit).map(|t| t.tier.clone()),
        Some(Tier::Candidate)
    );
}

#[test]
fn pe0250_a_tls_callback_that_walks_no_table_leaves_xd_a_candidate() {
    let map = map_with(&xd_image(&[0xC3]), true);
    assert_eq!(
        table(&map, CrtTableKind::TlsDynamicInit).map(|t| t.tier.clone()),
        Some(Tier::Candidate)
    );
    let found = uncertified(&map);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(
        found[0].contains("called none, not each in order"),
        "{}",
        found[0]
    );
}

// ===========================================================================
// The `atexit` wrapper
// ===========================================================================

/// The initializer, at 0x1300: `lea rcx, [ENTRY]; jmp WRAPPER`.
const INITIALIZER: u32 = 0x1300;
const WRAPPER: u32 = 0x1340;

/// An x64 image importing `ucrtbase.dll!<import>` (its slot at `.rdata`
/// 0x2000), with the `__xc` table (POGO-recorded) holding [`INITIALIZER`],
/// which hands [`ENTRY`] to `wrapper` at [`WRAPPER`].
fn atexit_image(import: &str, wrapper: &[u8]) -> PeImage {
    PeImage::load(&atexit_file(import, wrapper)).expect("the test image loads")
}

/// [`atexit_image`]'s file bytes.
fn atexit_file(import: &str, wrapper: &[u8]) -> Vec<u8> {
    let mut code = vec![0xC3u8; 0x400];
    let mut init = vec![0x48, 0x8D, 0x0D];
    init.extend_from_slice(&rel(ENTRY, INITIALIZER + 7));
    init.push(0xE9);
    init.extend_from_slice(&rel(WRAPPER, INITIALIZER + 12));
    put(&mut code, (INITIALIZER - 0x1000) as usize, &init);
    put(&mut code, (WRAPPER - 0x1000) as usize, wrapper);
    let mut rdata = Vec::new();
    put(&mut rdata, 0x00, &0x2090u64.to_le_bytes());
    put(&mut rdata, 0x20, &0x2090u64.to_le_bytes());
    let mut descriptor = [0u8; 20];
    descriptor[0..4].copy_from_slice(&0x2020u32.to_le_bytes());
    descriptor[12..16].copy_from_slice(&0x2080u32.to_le_bytes());
    descriptor[16..20].copy_from_slice(&0x2000u32.to_le_bytes());
    put(&mut rdata, 0x40, &descriptor);
    put(&mut rdata, 0x80, b"ucrtbase.dll\0");
    let mut name = import.as_bytes().to_vec();
    name.push(0);
    put(&mut rdata, 0x92, &name);
    put(
        &mut rdata,
        0x108,
        &(BASE + u64::from(INITIALIZER)).to_le_bytes(),
    );
    put(&mut rdata, 0x110, &[0; 8]);
    let mut directories = vec![(1usize, 0x2040u32, 40u32), (12, 0x2000, 16)];
    directories.push(with_pogo(&mut rdata, XC));
    rdata.resize(0x300, 0);
    test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &directories,
        INITIALIZER,
    )
}

/// `sub rsp, 28h; call [rip+slot]; add rsp, 28h; ret`, at [`WRAPPER`].
fn wrapper_calling_the_slot() -> Vec<u8> {
    let mut code = vec![0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15];
    code.extend_from_slice(&rel(0x2000, WRAPPER + 10));
    code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    code
}

#[test]
fn the_local_atexit_wrapper_is_identified_by_the_import_its_argument_reaches() {
    let map = map_with(
        &atexit_image("_crt_atexit", &wrapper_calling_the_slot()),
        true,
    );
    let wrappers: Vec<_> = map
        .crt_tables()
        .wrappers
        .iter()
        .map(|w| (w.function, w.role))
        .collect();
    assert_eq!(wrappers, vec![(WRAPPER, CrtWrapperRole::Atexit)]);
    assert_eq!(
        rules_of(&map.crt_tables().wrappers[0].proofs),
        vec!["crt.emulation-certificate"]
    );
    assert!(uncertified(&map).is_empty(), "{}", map.diagnostics());
}

#[test]
fn pe0250_a_function_that_hands_its_argument_elsewhere_is_no_atexit_wrapper() {
    // It reaches the CRT's `_crt_atexit`, but with RCX overwritten.
    let mut wrapper = vec![0x31, 0xC9]; // xor ecx, ecx
    let mut call = vec![0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15];
    call.extend_from_slice(&rel(0x2000, WRAPPER + 12));
    call.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    wrapper.extend(call);
    let map = map_with(&atexit_image("_crt_atexit", &wrapper), true);
    assert!(map.crt_tables().wrappers.is_empty());
    let found = map.diagnostics().by_code(CRT_WRAPPER_UNCERTIFIED);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(
        found[0]
            .message
            .contains("with 0x0 as the function argument 0"),
        "{}",
        found[0].message
    );
    // A guess that is not one is a note, and the map is whole.
    assert_eq!(found[0].severity, Severity::Note);
    assert_eq!(map.status(), &DataMapStatus::Complete);
    // Without an atexit-family import nothing is run at all.
    let map = map_with(&atexit_image("_cexit", &wrapper_calling_the_slot()), true);
    assert!(uncertified(&map).is_empty() && map.crt_tables().wrappers.is_empty());
}

fn rules_of(proofs: &[ProofStep]) -> Vec<&'static str> {
    proofs.iter().map(ProofStep::rule_id).collect()
}

/// Task K3h: the `data_map` fuzz target's seeds from this module's images.
pub(super) fn fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "certificate-initterm",
            static_file(INITTERM, Some(XC), (XC_A, XC_Z)),
        ),
        (
            "certificate-initterm-e",
            static_file(INITTERM_E, Some(XC), (XC_A, XC_Z)),
        ),
        (
            "certificate-other-table",
            static_file(INITTERM, None, (OTHER_A, OTHER_Z)),
        ),
        (
            "hostile-certificate-infinite-loop",
            static_file(FOREVER, Some(XC), (XC_A, XC_Z)),
        ),
        ("certificate-dyn-tls-init", xd_file(&dyn_tls_init())),
        ("certificate-tls-callback-walks-nothing", xd_file(&[0xC3])),
        (
            "certificate-atexit-wrapper",
            atexit_file("_crt_atexit", &wrapper_calling_the_slot()),
        ),
    ]
}
