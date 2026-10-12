//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `rtti/code_scan.rs` asked for. The record is `rdex/tests/mutants.recorded`.

use super::*;
use crate::rtti::scan::{SectionBytes, SectionView, Segment};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The x86 test module's base.
const B32: u64 = 0x40_0000;
/// A vptr value, inside the x86 module's `.rdata`.
const VT: u32 = 0x40_2000;
/// A global, inside the x86 module's `.rdata`.
const G: u32 = 0x40_2800;

/// A code section of `bytes` at `rva`.
fn code_section(rva: u32, bytes: SectionBytes<'static>) -> SectionView<'static> {
    SectionView {
        name: format!(".t{rva:x}"),
        rva,
        bytes,
        is_code: true,
        initialised: true,
        scanned: false,
        writable: false,
    }
}

/// The parent test module's image: `.text` (the code, padded with `int3`)
/// at 0x1000 and `.rdata` at 0x2000 whose first words point into `.text`,
/// here at any `base`.
fn module_at(is_64: bool, base: u64, code: Vec<u8>) -> Module<'static> {
    let mut text = code;
    text.resize(0x1000, 0xCC);
    let w = if is_64 { 8 } else { 4 };
    let mut rdata = vec![0u8; 0x1000];
    for i in 0..16 {
        let value = base + 0x1800 + i as u64 * 16;
        rdata[i * w..i * w + w].copy_from_slice(&value.to_le_bytes()[..w]);
    }
    Module {
        base,
        is_64,
        size_of_image: 0x3000,
        sections: vec![
            code_section(0x1000, SectionBytes::whole(Cow::Owned(text))),
            SectionView {
                name: ".rdata".to_string(),
                rva: 0x2000,
                bytes: SectionBytes::whole(Cow::Owned(rdata)),
                is_code: false,
                initialised: true,
                scanned: true,
                writable: false,
            },
        ],
        functions: Vec::new(),
        functions_refused: None,
        exports: HashMap::new(),
        imports: Vec::new(),
        imports_refused: None,
        imports_unnamed: Vec::new(),
        missing: Vec::new(),
        holes: Vec::new(),
        facts_refused: Vec::new(),
        source: "test",
        rich_verified: false,
        guard_fids: None,
        code_relocations: None,
        data_pointers: Vec::new(),
    }
}

fn x86(code: Vec<u8>) -> Module<'static> {
    module_at(false, B32, code)
}

/// `rel32` from the instruction ending at `next` (an RVA) to `target`.
fn rel(target: u32, next: u32) -> [u8; 4] {
    ((i64::from(target) - i64::from(next)) as i32).to_le_bytes()
}

/// x86 `mov eax, [address]` (8B 05 disp32): its displacement at +2.
fn load(address: u32) -> Vec<u8> {
    let mut code = vec![0x8B, 0x05];
    code.extend_from_slice(&address.to_le_bytes());
    code
}

fn function(module: &Module<'_>) -> (CodeFacts, FunctionEnd) {
    let entry = module.base + 0x1000;
    let (facts, ended, _) = scan_function(module, entry, entry + 0x100, 100);
    (facts, ended)
}

fn stores(facts: &CodeFacts) -> Vec<(u64, StoreBase, bool)> {
    facts
        .stores
        .iter()
        .map(|s| (s.value, s.base, s.vouched))
        .collect()
}

fn refs(module: &Module<'_>) -> DataReferences {
    scan_data_references(module, 1024, &Checkpoint::never()).expect("not cancelled")
}

fn addresses(found: &DataReferences) -> Vec<u64> {
    found.refs.keys().copied().collect()
}

// ---------------------------------------------------------------------------
// `scan_function` and `Operands::of`
// ---------------------------------------------------------------------------

/// x86 `mov ecx, VT; mov [eax+G], ecx; ret` on an image that lists no code
/// relocations: `eax` is unknown, so the store is placed by its
/// displacement `G`, and an image without a table vouches for every
/// displacement (sweep: the field `displacement_vouched` of the early
/// return, for an instruction that names no address, survived).
#[test]
fn a_displacement_on_an_image_without_a_table_is_vouched_for() {
    let mut code = vec![0xB9];
    code.extend_from_slice(&VT.to_le_bytes());
    code.extend_from_slice(&[0x89, 0x88]);
    code.extend_from_slice(&G.to_le_bytes());
    code.push(0xC3);
    let (facts, ended) = function(&x86(code));
    assert_eq!(ended, FunctionEnd::Return);
    assert_eq!(
        stores(&facts),
        [(u64::from(VT), StoreBase::ImageIndexed(u64::from(G)), true)],
        "an image without a code relocation table vouches for the displacement that places the store"
    );
}

/// x86 `mov dword ptr [eax+G], VT` twice: the first with a relocation at
/// its immediate only, the second at both its displacement and its
/// immediate. A store is vouched for only when both its value and the
/// displacement that places it are (sweep: `&&` for `||` in the
/// displacement's verdict and in the store's, and the bounds of the slice
/// of relocation sites `scan_function` hands each instruction).
#[test]
fn scan_function_vouches_for_each_operand_by_its_own_relocation() {
    let g2 = G + 0x10;
    let mut code = vec![0xC7, 0x80]; // at 0x1000: disp at 0x1002, imm at 0x1006
    code.extend_from_slice(&G.to_le_bytes());
    code.extend_from_slice(&VT.to_le_bytes());
    code.extend_from_slice(&[0xC7, 0x80]); // at 0x100A: disp at 0x100C, imm at 0x1010
    code.extend_from_slice(&g2.to_le_bytes());
    code.extend_from_slice(&VT.to_le_bytes());
    code.push(0xC3);
    let mut m = x86(code);
    m.code_relocations = Some(vec![0x1006, 0x100C, 0x1010]);
    let (facts, ended) = function(&m);
    assert_eq!(ended, FunctionEnd::Return);
    assert_eq!(
        stores(&facts),
        [
            (u64::from(VT), StoreBase::ImageIndexed(u64::from(G)), false),
            (u64::from(VT), StoreBase::ImageIndexed(u64::from(g2)), true),
        ],
        "the first store's displacement has no relocation, so it is not vouched for; the second's value and displacement both have one"
    );
}

/// x64 `call 0x1010` (inside the window), `call rax`, `jmp short` back
/// inside the window: both calls are recorded, the first with the entry's
/// `this`, the indirect one with no target; a jump inside the window is a
/// branch of the function's own, not a tail call, and is not recorded
/// (sweep: the `!` of `!tail` survived).
#[test]
fn calls_inside_the_window_and_indirect_calls_are_recorded_and_an_inner_jump_is_not() {
    let mut code = vec![0xE8];
    code.extend_from_slice(&rel(0x1010, 0x1005));
    code.extend_from_slice(&[0xFF, 0xD0]); // call rax, at 0x1005
    code.extend_from_slice(&[0xEB, 0xF7]); // jmp 0x1000, at 0x1007
    let m = module_at(true, 0x1_4000_0000, code);
    let (facts, ended) = function(&m);
    assert_eq!(ended, FunctionEnd::Open);
    let calls: Vec<(u64, Option<u64>, Option<ThisArg>, bool)> = facts
        .calls
        .iter()
        .map(|c| (c.at - m.base, c.target.map(|t| t - m.base), c.this, c.tail))
        .collect();
    assert_eq!(
        calls,
        [
            (0x1000, Some(0x1010), Some(ThisArg::This(0)), false),
            (0x1005, None, None, false),
        ],
        "both calls, and not the jump inside the window"
    );
}

/// x64 `/Od` in the image mode: `mov [rsp+8], rcx; mov rax, [rsp+8];
/// lea rdx, [rip+vt]; mov [rax+10h], rdx; ret` stores through `this + 16`
/// (sweep: the store branch's `this` of a register source survived).
#[test]
fn a_this_spilled_and_reloaded_is_followed_in_the_image_mode() {
    let mut code = vec![0x48, 0x89, 0x4C, 0x24, 0x08, 0x48, 0x8B, 0x44, 0x24, 0x08];
    code.extend_from_slice(&[0x48, 0x8D, 0x15]);
    code.extend_from_slice(&rel(0x2000, 0x1011));
    code.extend_from_slice(&[0x48, 0x89, 0x50, 0x10, 0xC3]);
    let m = module_at(true, 0x1_4000_0000, code);
    let (facts, ended) = function(&m);
    assert_eq!(ended, FunctionEnd::Return);
    assert_eq!(
        stores(&facts),
        [(0x1_4000_2000, StoreBase::This(16), true)],
        "this spilled to [rsp+8] and reloaded into rax is still this"
    );
}

/// An x64 image loaded below 4 GiB, where a 32-bit displacement can be an
/// address of the image: `lea rdx, [rip+vt]; mov [rax+G], rdx; ret` with
/// `rax` unknown is not placed by its displacement — that rule is x86's,
/// where `[reg + X]` with a full displacement is an image address plus an
/// index (sweep: both `&&` of that rule for `||` survived).
#[test]
fn an_x64_store_through_an_unknown_register_is_not_placed_by_its_displacement() {
    let mut code = vec![0x48, 0x8D, 0x15];
    code.extend_from_slice(&rel(0x2000, 0x1007));
    code.extend_from_slice(&[0x48, 0x89, 0x90]);
    code.extend_from_slice(&G.to_le_bytes());
    code.push(0xC3);
    let m = module_at(true, B32, code);
    let (facts, ended) = function(&m);
    assert_eq!(ended, FunctionEnd::Return);
    assert!(
        facts.stores.is_empty() && facts.writes.is_empty(),
        "an x64 [unknown + disp32] places nothing, even when disp32 is an address of a low image: {:?} {:?}",
        facts.stores,
        facts.writes
    );
}

// ---------------------------------------------------------------------------
// `AccessTally`
// ---------------------------------------------------------------------------

/// Four widths are kept by name, a fifth is counted in `others` (sweep:
/// the bound `<` for `<=` survived; it indexes past the array).
#[test]
fn an_access_tally_keeps_four_widths_and_counts_the_rest() {
    let mut tally = AccessTally::default();
    for bytes in [1u8, 2, 4, 8, 16, 16] {
        tally.add(bytes);
    }
    assert_eq!(tally.widths(), [(1, 1), (2, 1), (4, 1), (8, 1)]);
    assert_eq!(tally.others, 2, "the fifth width's two accesses");
    assert_eq!(tally.count(), 6);
    assert!(tally.mixed());
}

/// `mixed`: more than one width, or any access counted past the widths
/// kept (sweep: `false`, `||` for `&&`, and both `>` for `<` survived).
#[test]
fn a_tally_is_mixed_at_more_than_one_width_only() {
    let mut tally = AccessTally::default();
    assert!(!tally.mixed(), "no access is not mixed");
    tally.add(4);
    tally.add(4);
    assert!(!tally.mixed(), "one width twice is not mixed");
    tally.add(8);
    assert!(tally.mixed(), "two widths are mixed");
    // `others` is the crate's to set: an access at a width not kept is a
    // width of its own, so a tally holding one is mixed.
    let only_others = AccessTally {
        others: 1,
        ..AccessTally::default()
    };
    assert!(only_others.mixed(), "an access counted in others is mixed");
}

// ---------------------------------------------------------------------------
// `scan_data_references`
// ---------------------------------------------------------------------------

/// A reference in a segment past a hole is named at its own address: the
/// segment's offset is added to the section's (sweep: `+` for `-`).
#[test]
fn a_reference_in_a_later_segment_is_named_at_its_own_site() {
    let mut m = x86(vec![0xC3]);
    let mut later = load(G);
    later.push(0xC3);
    m.sections[0] = code_section(
        0x1000,
        SectionBytes::new(
            0x1000,
            vec![
                (0, Segment::Cow(Cow::Owned(vec![0x90; 0x100]))),
                (0x200, Segment::Cow(Cow::Owned(later))),
            ],
        ),
    );
    let found = refs(&m);
    assert_eq!(found.decoded, 0x100 + 7);
    assert_eq!(addresses(&found), [u64::from(G)]);
    assert_eq!(
        found.refs[&u64::from(G)].site,
        B32 + 0x1200,
        "the load sits at the section's RVA plus its segment's offset"
    );
}

/// Two code sections over one buffer: its bytes are decoded once (sweep:
/// the aliasing test's end `+` for `-`, and its `>` for `<` and `==`).
#[test]
fn bytes_two_code_sections_share_are_decoded_once_for_the_references() {
    let mut page = load(G);
    page.push(0xC3);
    page.resize(0x1000, 0xCC);
    let shared = Arc::new(page);
    let view = |rva: u32| {
        code_section(
            rva,
            SectionBytes::new(
                0x1000,
                vec![(0, Segment::Shared(Arc::clone(&shared), 0..0x1000))],
            ),
        )
    };
    let mut m = x86(vec![]);
    m.sections = vec![view(0x1000), m.sections.remove(1), view(0x3000)];
    m.size_of_image = 0x4000;
    let found = refs(&m);
    assert_eq!(found.decoded, 0x1000, "the shared bytes are decoded once");
    assert_eq!(found.refs[&u64::from(G)].site, B32 + 0x1000);
}

/// Two code sections over distinct buffers are both decoded (sweep: the
/// aliasing test's end `+` for `*`), and the bytes decoded are counted
/// (`+=` for `*=`).
#[test]
fn distinct_code_sections_are_each_decoded_for_the_references() {
    let mut first = load(G);
    first.push(0xC3);
    let mut m = x86(first);
    let mut second = load(G + 4);
    second.push(0xC3);
    second.resize(0x1000, 0xCC);
    m.sections.push(code_section(
        0x3000,
        SectionBytes::whole(Cow::Owned(second)),
    ));
    m.size_of_image = 0x4000;
    let found = refs(&m);
    assert_eq!(found.decoded, 0x2000, "both sections are decoded");
    assert_eq!(addresses(&found), [u64::from(G), u64::from(G + 4)]);
}

/// Two code sections whose bytes touch in one buffer share none, and both
/// are decoded (sweep: the aliasing test's `>` for `>=`).
#[test]
fn touching_segments_are_both_decoded_for_the_references() {
    let mut page = load(G);
    page.push(0xC3);
    page.resize(0x800, 0xCC);
    page.extend(load(G + 4));
    page.push(0xC3);
    page.resize(0x1000, 0xCC);
    let shared = Arc::new(page);
    let view = |rva: u32, range: std::ops::Range<usize>| {
        code_section(
            rva,
            SectionBytes::new(
                0x800,
                vec![(0, Segment::Shared(Arc::clone(&shared), range))],
            ),
        )
    };
    let mut m = x86(vec![]);
    m.sections[0] = view(0x1000, 0..0x800);
    m.sections.push(view(0x3000, 0x800..0x1000));
    m.size_of_image = 0x4000;
    let found = refs(&m);
    assert_eq!(found.decoded, 0x1000, "touching halves are both decoded");
    assert_eq!(addresses(&found), [u64::from(G), u64::from(G + 4)]);
}

/// An image whose headers place it at address zero is scanned like any
/// other: no arithmetic divides by the base (sweep: `ip - base` for
/// `ip / base`).
#[test]
fn an_image_at_address_zero_is_scanned() {
    let mut code = load(0x2000);
    code.push(0xC3);
    let m = module_at(false, 0, code);
    let found = refs(&m);
    assert_eq!(addresses(&found), [0x2000]);
    assert_eq!(found.refs[&0x2000].accesses.widths(), [(4, 1)]);
}

/// `mov eax, [A]` with a relocation at its displacement and `mov eax, [B]`
/// with none: the table vouches for one of two absolute operands, not
/// fewer than half, so it is the code's and only `A` is kept (sweep: the
/// relocation cursor's and the site slice's bounds, the RVA's `-`, the
/// relocated count's `+=`, the threshold's `<`, and the `!` of the
/// retain).
#[test]
fn only_the_relocated_absolute_operand_is_kept_when_the_table_vouches_for_half() {
    let (a, b) = (G, G + 8);
    let mut code = load(a); // at 0x1000: disp at 0x1002
    code.extend(load(b)); // at 0x1006: disp at 0x1008
    code.push(0xC3);
    let mut m = x86(code);
    m.code_relocations = Some(vec![0x1002]);
    let found = refs(&m);
    assert_eq!(
        addresses(&found),
        [u64::from(a)],
        "the operand the table vouches for is kept, the other is not"
    );
}

/// A table that names no site of the code vouches for fewer than half of
/// its absolute operands: it is not the code's, and every operand is kept
/// (sweep: the absolute count's `+=`, the `||` of the rule, and the
/// threshold's `<` for `==` and `>`).
#[test]
fn a_table_that_vouches_for_fewer_than_half_is_disowned() {
    let mut code = load(G);
    code.push(0xC3);
    let mut m = x86(code);
    m.code_relocations = Some(vec![0x1800]);
    let found = refs(&m);
    assert_eq!(
        addresses(&found),
        [u64::from(G)],
        "a disowned table filters nothing"
    );
}

/// The relocations name a site in the first code section only: the
/// second's cursor starts past every site, and must not read one (sweep:
/// the cursor's bound `<` for `==` read `sites[len]`).
#[test]
fn relocations_listed_only_for_an_earlier_code_section() {
    let mut first = load(G);
    first.push(0xC3);
    let mut m = x86(first);
    let mut second = load(G + 8);
    second.push(0xC3);
    second.resize(0x1000, 0xCC);
    m.sections.push(code_section(
        0x3000,
        SectionBytes::whole(Cow::Owned(second)),
    ));
    m.size_of_image = 0x4000;
    m.code_relocations = Some(vec![0x1002]);
    let found = refs(&m);
    assert_eq!(
        addresses(&found),
        [u64::from(G)],
        "one of two operands vouched for: the table is kept"
    );
}

/// An immediate equal to an address takes it where it is pushed, but a
/// `cmp eax, imm` on an image without a table takes nothing — the absence
/// of a table is not a relocation (sweep: `&&` for `||`).
#[test]
fn an_immediate_compared_without_a_table_takes_nothing() {
    let mut code = vec![0x3D]; // cmp eax, G
    code.extend_from_slice(&G.to_le_bytes());
    code.push(0x68); // push G + 8, at 0x1005
    code.extend_from_slice(&(G + 8).to_le_bytes());
    code.push(0xC3);
    let found = refs(&x86(code));
    assert_eq!(
        addresses(&found),
        [u64::from(G + 8)],
        "only the pushed immediate is named"
    );
    assert_eq!(found.refs[&u64::from(G + 8)].taken, Some(B32 + 0x1005));
}

/// A module whose one code section is `len` bytes of `nop`s at RVA
/// 0x10_0000.
fn nops(len: usize) -> Module<'static> {
    let mut m = x86(vec![0xC3]);
    m.sections[0] = code_section(
        0x10_0000,
        SectionBytes::whole(Cow::Owned(vec![0x90u8; len])),
    );
    m.size_of_image = 0x10_0000 + len as u32;
    m
}

/// A probe that counts its asks and answers `cancel_after < asks`.
fn counting(cancel_after: usize) -> (Arc<AtomicUsize>, crate::cancel::CancelProbe) {
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let probe: crate::cancel::CancelProbe =
        Arc::new(move || counter.fetch_add(1, Ordering::Relaxed) >= cancel_after);
    (asked, probe)
}

/// One segment of a little over 256 KiB: the probe is asked once for the
/// segment and once by the stride, at the 256th KiB decoded (sweep: the
/// position's `+` for `*` and `-` for `/`, and the next KiB's `+=` for
/// `*=`).
#[test]
fn the_probe_is_asked_once_per_256_kib_decoded() {
    let (asked, probe) = counting(usize::MAX);
    let checkpoint = Checkpoint::new(Some(&probe));
    let found = scan_data_references(&nops(0x40400), 1024, &checkpoint).expect("not cancelled");
    assert_eq!(found.decoded, 0x40400);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "one ask for the segment and one at 256 KiB decoded"
    );
}

/// A probe that cancels from its second ask on: a 4 KiB image asks it once,
/// for its one segment, and is not cancelled. The KiB loop ticks the
/// stride only while the position has passed the next KiB; inverted, it
/// ticked forever (sweep: `>=` for `<` hung; with this probe it is a
/// cancel, not a hang).
#[test]
fn a_small_image_asks_the_probe_once() {
    let (asked, probe) = counting(1);
    let checkpoint = Checkpoint::new(Some(&probe));
    let found = scan_data_references(&nops(0x1000), 1024, &checkpoint);
    assert!(
        found.is_ok(),
        "4 KiB decoded asks once, for the segment, and the probe answers no to its first ask"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// The relocation cursor and the slice's end both advance: a site before
/// later instructions is passed, not stared at (sweep: both `+= 1` for
/// `*= 1` hung). A watchdog turns a hang into a failure: the scan takes
/// milliseconds, and the test waits 30 s.
#[test]
fn the_relocation_cursor_passes_each_site() {
    let mut code = load(G);
    code.extend(load(G + 8));
    code.push(0xC3);
    let mut m = x86(code);
    m.code_relocations = Some(vec![0x1002]);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let found = scan_data_references(&m, 1024, &Checkpoint::never()).map(|f| addresses(&f));
        let _ = tx.send(found);
    });
    let found = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the scan of a 4 KiB image finishes within 30 s; it hung on a relocation site")
        .expect("not cancelled");
    assert_eq!(found, [u64::from(G)]);
}

/// The byte ceiling: two segments of 0x100 bytes, each naming one global,
/// are both decoded under a ceiling of exactly 0x200; under 0x1FF the
/// second is not, and the scan says which ceiling stopped it (sweep: the
/// ceiling's `>` for `>=` and `==`, and its `+` for `*`). The ceiling is a
/// parameter so its edge is tested at a small size (task K3h-d).
#[test]
fn the_byte_ceiling_admits_a_segment_that_reaches_it_exactly() {
    let segment = |address: u32| {
        let mut bytes = load(address);
        bytes.push(0xC3);
        bytes.resize(0x100, 0xCC);
        Segment::Cow(Cow::Owned(bytes))
    };
    let mut m = x86(vec![]);
    m.sections[0] = code_section(
        0x1000,
        SectionBytes::new(0x1000, vec![(0, segment(G)), (0x200, segment(G + 4))]),
    );
    let within = |max_bytes: u64| {
        scan_data_references_within(&m, 1024, max_bytes, &Checkpoint::never())
            .expect("not cancelled")
    };
    let found = within(0x200);
    assert_eq!(
        (found.decoded, found.capped),
        (0x200, None),
        "bytes that reach the ceiling exactly are all decoded"
    );
    assert_eq!(addresses(&found), [u64::from(G), u64::from(G + 4)]);
    let found = within(0x1FF);
    assert_eq!(
        (found.decoded, found.capped),
        (0x100, Some("MAX_CODE_SCAN_BYTES_PER_IMAGE")),
        "the segment that would pass the ceiling is not decoded"
    );
    assert_eq!(addresses(&found), [u64::from(G)]);
}
