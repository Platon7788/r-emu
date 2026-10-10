//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/globals.rs` asked for. The record is `rdex/tests/mutants.recorded`.
//!
//! x64 images laid by hand, as `tests/globals.rs` lays them (its builders
//! are private to it, so the few this file needs are restated here), the
//! vtable heads handed in by hand.

#[allow(unused_imports)]
use super::*;
use crate::data_map::arbiter::Word;
use crate::data_map::globals::{Found, Inputs, Limits, find_with_heads};
use crate::diagnostics::{
    ATEXIT_TARGET_NOT_FUNCTION, DATA_MAP_CEILING, INITIALIZER_CLASS_CONTESTED,
    INITIALIZER_CLASS_OPEN,
};
use crate::function_map::FunctionMap;
use crate::pe_imports::{ImportName, PeImport};

/// The vtable heads (RVAs in `.rdata`) and their classes.
const VT_BASE: u32 = 0x2_0100;
const VT_DERIVED: u32 = 0x2_0120;
const VT_OTHER: u32 = 0x2_0140;
/// The secondary vtable of `Derived`, at subobject offset 0x10.
const VT_DERIVED_2: u32 = 0x2_0160;
/// Globals in `.data`.
const G: u32 = 0x3_0000;
const G2: u32 = 0x3_0040;
/// The certified `atexit` wrapper.
const WRAP: u32 = 0x1F00;
/// A CRT `atexit` import's slot, in `.rdata`.
const SLOT: u32 = 0x2_0380;
/// The unwind info every `.pdata` entry names.
const UNWIND: u32 = 0x2_0300;
const PDATA: u32 = 0x4_0000;
const RELOC: u32 = 0x5_0000;

fn va(rva: u32) -> u64 {
    BASE + u64::from(rva)
}

fn heads() -> Vec<(u64, &'static str, i64)> {
    vec![
        (va(VT_BASE), "Base", 0),
        (va(VT_DERIVED), "Derived", 0),
        (va(VT_OTHER), "Other", 0),
        (va(VT_DERIVED_2), "Derived", 0x10),
    ]
}

/// Each function at the RVA it lands at, each one a `.pdata` entry.
struct Asm {
    code: Vec<u8>,
    functions: Vec<(u32, u32)>,
}

impl Asm {
    fn new() -> Self {
        Asm {
            code: vec![0xCC; 0x1000],
            functions: Vec::new(),
        }
    }

    fn at(&mut self, rva: u32, bytes: &[u8]) {
        let at = (rva - 0x1000) as usize;
        while self.code.len() < at + bytes.len() {
            self.code.push(0xCC);
        }
        self.code[at..at + bytes.len()].copy_from_slice(bytes);
        self.functions.push((rva, rva + bytes.len().max(1) as u32));
    }

    fn pdata(&self) -> Vec<u8> {
        let mut functions = self.functions.clone();
        functions.sort_unstable();
        let entries: Vec<(u32, u32, u32)> =
            functions.iter().map(|&(b, e)| (b, e, UNWIND)).collect();
        test_image::pdata(&entries)
    }
}

/// A function's bytes from `rva`, instruction by instruction.
struct F {
    rva: u32,
    bytes: Vec<u8>,
}

impl F {
    fn at(rva: u32) -> Self {
        F {
            rva,
            bytes: Vec::new(),
        }
    }

    fn here(&self) -> u32 {
        self.rva + self.bytes.len() as u32
    }

    fn rel(&self, target: u32, len: u32) -> [u8; 4] {
        ((i64::from(target) - i64::from(self.here() + len)) as i32).to_le_bytes()
    }

    /// `lea <reg>, [rip+target]`; `r`: the register is r8..r15.
    fn lea(mut self, reg: u8, r: bool, target: u32) -> Self {
        let rel = self.rel(target, 7);
        self.bytes
            .extend_from_slice(&[if r { 0x4C } else { 0x48 }, 0x8D, 0x05 | (reg << 3)]);
        self.bytes.extend_from_slice(&rel);
        self
    }

    /// `mov [rip+target], rax`.
    fn store_rax(mut self, target: u32) -> Self {
        let rel = self.rel(target, 7);
        self.bytes.extend_from_slice(&[0x48, 0x89, 0x05]);
        self.bytes.extend_from_slice(&rel);
        self
    }

    /// `mov [rcx+disp8], rax`.
    fn store_this(mut self, disp: u8) -> Self {
        self.bytes.extend_from_slice(&[0x48, 0x89, 0x41, disp]);
        self
    }

    /// `mov rax, imm64` (an absolute immediate no relocation vouches for).
    fn movabs_rax(mut self, value: u64) -> Self {
        self.bytes.extend_from_slice(&[0x48, 0xB8]);
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    fn edx(mut self, imm: u32) -> Self {
        self.bytes.push(0xBA);
        self.bytes.extend_from_slice(&imm.to_le_bytes());
        self
    }

    fn r8d(mut self, imm: u32) -> Self {
        self.bytes.extend_from_slice(&[0x41, 0xB8]);
        self.bytes.extend_from_slice(&imm.to_le_bytes());
        self
    }

    fn call(mut self, target: u32) -> Self {
        let rel = self.rel(target, 5);
        self.bytes.push(0xE8);
        self.bytes.extend_from_slice(&rel);
        self
    }

    /// `call [rip+slot]`.
    fn call_slot(mut self, slot: u32) -> Self {
        let rel = self.rel(slot, 6);
        self.bytes.extend_from_slice(&[0xFF, 0x15]);
        self.bytes.extend_from_slice(&rel);
        self
    }

    /// `jmp [rip+slot]`.
    fn jmp_slot(mut self, slot: u32) -> Self {
        let rel = self.rel(slot, 6);
        self.bytes.extend_from_slice(&[0xFF, 0x25]);
        self.bytes.extend_from_slice(&rel);
        self
    }

    fn jmp(mut self, target: u32) -> Self {
        let rel = self.rel(target, 5);
        self.bytes.push(0xE9);
        self.bytes.extend_from_slice(&rel);
        self
    }

    fn raw(mut self, bytes: &[u8]) -> Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    /// `jmp rax`: an indirect jump.
    fn jmp_rax(self) -> Self {
        self.raw(&[0xFF, 0xE0])
    }

    fn ret(mut self) -> Self {
        self.bytes.push(0xC3);
        self
    }

    fn put(self, asm: &mut Asm) {
        asm.at(self.rva, &self.bytes);
    }
}

/// The x64 image: `.text` from `asm`, `.rdata` at 0x20000, `.data` at
/// 0x30000 (0x4000 bytes), `.pdata` at 0x40000; with `reloc`, a `.reloc`
/// at 0x50000 listing one `DIR64` site in `.text` (0x1F80, filler), so the
/// image states its code relocations and an absolute operand is vouched
/// for only by one.
fn image_with(asm: Asm, reloc: bool) -> PeImage {
    let mut rdata = vec![0u8; 0x400];
    for at in [VT_BASE, VT_DERIVED, VT_OTHER, VT_DERIVED_2] {
        let o = (at - 0x2_0000) as usize;
        rdata[o..o + 8].copy_from_slice(&(BASE + 0x1000).to_le_bytes());
    }
    let u = (UNWIND - 0x2_0000) as usize;
    rdata[u..u + 4].copy_from_slice(&[1, 0, 0, 0]);
    let pdata = asm.pdata();
    let size = pdata.len() as u32;
    let mut sections = vec![
        (".text", 0x1000, CODE, asm.code),
        (".rdata", 0x2_0000, RDATA, rdata),
        (".data", 0x3_0000, DATA, vec![0u8; 0x4000]),
        (".pdata", PDATA, RDATA, pdata),
    ];
    let mut directories = vec![(3usize, PDATA, size)];
    if reloc {
        let mut block = Vec::new();
        block.extend_from_slice(&0x1000u32.to_le_bytes());
        block.extend_from_slice(&12u32.to_le_bytes());
        block.extend_from_slice(&((0xAu16 << 12) | 0xF80).to_le_bytes());
        block.extend_from_slice(&0u16.to_le_bytes());
        directories.push((5, RELOC, block.len() as u32));
        sections.push((".reloc", RELOC, RDATA, block));
    }
    PeImage::load(&test_image::build_file(
        true,
        &sections,
        &directories,
        0x1000,
    ))
    .expect("the test image loads")
}

fn image(asm: Asm) -> PeImage {
    image_with(asm, false)
}

fn atexit_wrapper(function: u32, proofs: Vec<ProofStep>) -> CrtWrapper {
    CrtWrapper {
        function,
        role: CrtWrapperRole::Atexit,
        tier: Tier::Inferred,
        proofs,
    }
}

/// One table of `kind` at `tier` holding `initializers`, and `wrappers`.
fn table_of(
    kind: CrtTableKind,
    tier: Tier,
    initializers: &[u32],
    wrappers: Vec<CrtWrapper>,
) -> CrtTables {
    let entries = initializers
        .iter()
        .enumerate()
        .map(|(i, &target)| CrtEntry {
            slot: 0x2_0208 + 8 * i as u32,
            target: Some(target),
            constructs: Vec::new(),
            registers: Vec::new(),
        })
        .collect();
    CrtTables {
        found: vec![CrtTable {
            kind,
            start: 0x2_0200,
            end: 0x2_0208 + 8 * initializers.len() as u32,
            entries,
            tier,
            proofs: Vec::new(),
        }],
        not_found: Vec::new(),
        not_searched: Vec::new(),
        wrappers,
    }
}

/// The `__xc` table holding `initializers`, Proven, with the wrapper at
/// [`WRAP`].
fn tables(initializers: &[u32]) -> CrtTables {
    table_of(
        CrtTableKind::CxxInit,
        Tier::Proven,
        initializers,
        vec![atexit_wrapper(WRAP, Vec::new())],
    )
}

/// Everything a search can be handed.
struct Run {
    tables: CrtTables,
    words: Vec<Word>,
    limits: Limits,
    heads: Vec<(u64, &'static str, i64)>,
    imports: Option<Vec<PeImport>>,
}

impl Run {
    fn new(tables: CrtTables) -> Self {
        Run {
            tables,
            words: Vec::new(),
            limits: Limits::default(),
            heads: heads(),
            imports: None,
        }
    }

    fn over(&self, image: &PeImage) -> Found {
        let parsed = ParsedImage::new(image);
        let functions = FunctionMap::of(image, None);
        find_with_heads(
            &Inputs {
                parsed: &parsed,
                functions: &functions,
                types: None,
                caller_types: false,
                tables: &self.tables,
                imports: self.imports.as_deref(),
                words: &self.words,
                relocated: &[],
                certificates: true,
            },
            self.limits,
            &self.heads,
            &Checkpoint::never(),
        )
        .expect("no probe")
    }
}

fn search(image: &PeImage, tables: &CrtTables) -> Found {
    Run::new(tables.clone()).over(image)
}

fn classes(found: &Found) -> Vec<(u32, u32, String, Tier, Vec<&'static str>)> {
    found
        .claims
        .iter()
        .map(|c| {
            let ty = match &c.kind {
                ItemKind::Global {
                    ty: GlobalType::Class { class, .. },
                } => class.name.clone(),
                ItemKind::Global {
                    ty:
                        GlobalType::ClassArray {
                            class,
                            count,
                            stride,
                        },
                } => format!("{}[{count}] by {stride:#x}", class.name),
                other => format!("{other:?}"),
            };
            (
                c.start,
                c.end,
                ty,
                c.tier.clone(),
                c.proofs.iter().map(ProofStep::rule_id).collect(),
            )
        })
        .collect()
}

fn codes_of(found: &Found, code: &str) -> Vec<String> {
    found
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .map(|d| d.message.clone())
        .collect()
}

fn ceilings(found: &Found) -> Vec<(&'static str, u64, u64)> {
    found
        .partial
        .iter()
        .filter_map(|p| match p {
            PartialReason::Ceiling {
                limit,
                cap,
                reached,
            } => Some((*limit, *cap, *reached)),
            _ => None,
        })
        .collect()
}

/// The plain initializer: `Derived`'s head stored straight into `global`.
fn direct_store(rva: u32, global: u32) -> F {
    F::at(rva).lea(0, false, VT_DERIVED).store_rax(global)
}

/// An x64 `eh vector constructor iterator`(array, size, count, ctor, dtor).
fn iterator() -> Vec<u8> {
    vec![
        0x53, 0x56, 0x57, 0x41, 0x54, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0xCB, 0x48, 0x89, 0xD6,
        0x4C, 0x89, 0xC7, 0x4D, 0x89, 0xCC, 0x48, 0x85, 0xFF, 0x74, 0x0E, 0x48, 0x89, 0xD9, 0x41,
        0xFF, 0xD4, 0x48, 0x01, 0xF3, 0x48, 0xFF, 0xCF, 0xEB, 0xED, 0x48, 0x83, 0xC4, 0x28, 0x41,
        0x5C, 0x5F, 0x5E, 0x5B, 0xC3,
    ]
}

/// The element constructor at 0x1100: `Base`'s head at `this`.
fn element_ctor(asm: &mut Asm) {
    F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_this(0)
        .ret()
        .put(asm);
}

/// The vector iterator's four arguments: `G`, `size`, `count`, the element
/// constructor at 0x1100.
fn array_args(f: F, array: u32, size: u32, count: u32) -> F {
    f.lea(1, false, array)
        .edx(size)
        .r8d(count)
        .lea(1, true, 0x1100)
}

// ---------------------------------------------------------------------------
// The work budget (`charge`)
// ---------------------------------------------------------------------------

/// A work budget exactly the units a search spends is enough: the last
/// unit, which leaves nothing, is still spent, and the map is whole.
#[test]
fn a_work_budget_of_exactly_the_units_spent_is_not_a_ceiling() {
    let build = || {
        let mut asm = Asm::new();
        direct_store(0x1000, G).ret().put(&mut asm);
        image(asm)
    };
    let tables = tables(&[0x1000]);
    let free = search(&build(), &tables);
    assert!(free.work > 0, "the search spent no work at all");
    assert_eq!(classes(&free).len(), 1, "{:?}", free.diagnostics);
    let mut run = Run::new(tables);
    run.limits = Limits {
        work: free.work,
        ..Limits::default()
    };
    let exact = run.over(&build());
    assert_eq!(
        ceilings(&exact),
        vec![],
        "a budget of exactly the {} units spent must not be reported as reached",
        free.work
    );
    assert!(
        codes_of(&exact, DATA_MAP_CEILING).is_empty(),
        "{:?}",
        exact.diagnostics
    );
    assert_eq!(classes(&exact), classes(&free));
    assert_eq!(exact.work, free.work);
}

/// Once the work budget is spent no further initializer is read, even
/// while the decode budget lasts: the ceiling names one of two read.
#[test]
fn a_spent_work_budget_stops_the_reading_of_initializers() {
    let mut asm = Asm::new();
    direct_store(0x1000, G).ret().put(&mut asm);
    direct_store(0x1040, G2).ret().put(&mut asm);
    let mut run = Run::new(tables(&[0x1000, 0x1040]));
    run.limits = Limits {
        work: 1,
        ..Limits::default()
    };
    let found = run.over(&image(asm));
    let ceiling = codes_of(&found, DATA_MAP_CEILING);
    assert_eq!(ceiling.len(), 1, "{ceiling:?}");
    assert!(
        ceiling[0].contains("MAX_DATA_GLOBALS_WORK")
            && ceiling[0].contains("(1 of 2 initializers read)"),
        "the second initializer must not be read past the spent work budget: {}",
        ceiling[0]
    );
}

// ---------------------------------------------------------------------------
// Addresses: `rva`, `is_data`
// ---------------------------------------------------------------------------

/// The address one past the image's last byte is no address of it: handed
/// to `atexit`, it is no constant address (an open), never a `PE0253`
/// registration attempt as the byte before it is.
#[test]
fn the_address_at_the_size_of_the_image_is_outside_it() {
    let size = {
        let mut asm = Asm::new();
        F::at(0x1000).ret().put(&mut asm);
        F::at(WRAP).ret().put(&mut asm);
        u32::try_from(image(asm).size_of_image()).expect("a small image")
    };
    let build = |target: u32| {
        let mut asm = Asm::new();
        F::at(0x1000)
            .lea(1, false, target)
            .call(WRAP)
            .ret()
            .put(&mut asm);
        F::at(WRAP).ret().put(&mut asm);
        image(asm)
    };
    let tables = tables(&[0x1000]);
    // The last byte of the image: an address, not a function: PE0253.
    let inside = search(&build(size - 8), &tables);
    assert_eq!(
        codes_of(&inside, ATEXIT_TARGET_NOT_FUNCTION).len(),
        1,
        "{:?}",
        inside.diagnostics
    );
    // One past it: not an address of the image at all.
    let outside = search(&build(size), &tables);
    assert!(
        codes_of(&outside, ATEXIT_TARGET_NOT_FUNCTION).is_empty(),
        "{:#x}, the size of the image, was taken for an address of it: {:?}",
        size,
        outside.diagnostics
    );
    assert!(outside.atexit.is_empty());
}

/// `this` past the end of `.data`, in the gap before `.pdata` that no
/// section holds, is no data: the constructor's stores there name nothing.
/// The pointer 8 bytes before it, inside `.data`, does.
#[test]
fn a_this_outside_every_section_is_no_data_and_one_inside_is() {
    let data_end = {
        let image = image(Asm::new());
        let data = image
            .sections()
            .iter()
            .find(|s| s.rva == 0x3_0000)
            .expect("the .data section");
        let end = data.end_rva();
        assert!(
            image
                .sections()
                .iter()
                .all(|s| !(end >= s.rva && end < s.end_rva())),
            "the end of .data must lie in no section"
        );
        assert!(u64::from(end) + 8 <= image.size_of_image());
        end
    };
    let build = |this: u32| {
        let mut asm = Asm::new();
        F::at(0x1000).lea(1, false, this).jmp(0x1100).put(&mut asm);
        F::at(0x1100)
            .lea(0, false, VT_DERIVED)
            .store_this(0)
            .ret()
            .put(&mut asm);
        image(asm)
    };
    let tables = tables(&[0x1000]);
    let inside = search(&build(data_end - 8), &tables);
    assert_eq!(
        classes(&inside)
            .iter()
            .map(|c| (c.0, c.2.as_str()))
            .collect::<Vec<_>>(),
        vec![(data_end - 8, "Derived")]
    );
    let outside = search(&build(data_end), &tables);
    assert!(
        outside.claims.is_empty(),
        "this = {data_end:#x}, in no section, was read as data: {:?}",
        classes(&outside)
    );
    // And a `this` in the code section is no data either.
    let code = search(&build(0x1800), &tables);
    assert!(
        code.claims.is_empty(),
        "this in .text was read as data: {:?}",
        classes(&code)
    );
}

// ---------------------------------------------------------------------------
// Which tables are read
// ---------------------------------------------------------------------------

/// Only `__xc`/`__xi` tables at `Inferred` or better are read: a candidate
/// `__xc` table, or a proven `__xt` one, constructs nothing.
#[test]
fn a_candidate_initializer_table_or_a_terminator_table_is_not_read() {
    let build = || {
        let mut asm = Asm::new();
        direct_store(0x1000, G).ret().put(&mut asm);
        image(asm)
    };
    let read = search(&build(), &tables(&[0x1000]));
    assert_eq!(classes(&read).len(), 1, "{:?}", read.diagnostics);
    for (kind, tier) in [
        (CrtTableKind::CxxInit, Tier::Candidate),
        (CrtTableKind::Terminators, Tier::Proven),
    ] {
        let found = search(
            &build(),
            &table_of(kind, tier.clone(), &[0x1000], Vec::new()),
        );
        assert!(
            found.claims.is_empty() && found.constructs.is_empty(),
            "a {kind:?} table at {tier:?} was read: {:?}",
            classes(&found)
        );
    }
}

// ---------------------------------------------------------------------------
// The vector iterator ceiling
// ---------------------------------------------------------------------------

/// With no iterator certificate allowed, the one candidate is skipped and
/// the ceiling counts it.
#[test]
fn an_iterator_skipped_at_a_ceiling_of_zero_is_counted() {
    let mut asm = Asm::new();
    array_args(F::at(0x1000), G, 0x10, 3)
        .jmp(0x1800)
        .put(&mut asm);
    element_ctor(&mut asm);
    asm.at(0x1800, &iterator());
    let mut run = Run::new(tables(&[0x1000]));
    run.limits = Limits {
        iterators: 0,
        ..Limits::default()
    };
    let found = run.over(&image(asm));
    assert!(found.wrappers.is_empty());
    assert!(
        ceilings(&found).contains(&("MAX_VECTOR_ITERATOR_CERTIFICATES", 0, 1)),
        "{:?}",
        ceilings(&found)
    );
}

/// Two distinct iterators under a ceiling of one: one run, one skipped,
/// and the count reached is their sum, two.
#[test]
fn the_iterator_ceiling_counts_the_run_and_the_skipped_together() {
    let mut asm = Asm::new();
    let f = array_args(F::at(0x1000), G, 0x10, 3).call(0x1800);
    array_args(f, G2, 0x10, 3).call(0x1900).ret().put(&mut asm);
    element_ctor(&mut asm);
    asm.at(0x1800, &iterator());
    asm.at(0x1900, &iterator());
    let mut run = Run::new(tables(&[0x1000]));
    run.limits = Limits {
        iterators: 1,
        ..Limits::default()
    };
    let found = run.over(&image(asm));
    assert_eq!(found.wrappers.len(), 1, "{:?}", found.diagnostics);
    assert!(
        ceilings(&found).contains(&("MAX_VECTOR_ITERATOR_CERTIFICATES", 1, 2)),
        "one iterator run plus one skipped is two reached: {:?}",
        ceilings(&found)
    );
}

/// A call with the iterator's shape but an element size or a count of 0 is
/// no array: the iterator is never run.
#[test]
fn an_array_of_size_zero_or_count_zero_runs_no_iterator() {
    for (size, count) in [(0, 3), (0x10, 0)] {
        let mut asm = Asm::new();
        array_args(F::at(0x1000), G, size, count)
            .jmp(0x1800)
            .put(&mut asm);
        element_ctor(&mut asm);
        asm.at(0x1800, &iterator());
        let found = search(&image(asm), &tables(&[0x1000]));
        assert!(
            found.wrappers.is_empty(),
            "size {size:#x} count {count}: the iterator was run: {:?}",
            found.wrappers
        );
        assert!(found.claims.is_empty(), "{:?}", classes(&found));
    }
}

// ---------------------------------------------------------------------------
// Which stores count: heads, vouching, indexed stores
// ---------------------------------------------------------------------------

/// On an image that lists its code relocations, a store is read only when
/// they vouch for its value (a RIP-relative `lea` needs none) — in the
/// initializer (`events`) and in a constructor (`summary`) alike: the
/// vouched `Derived` stores name the globals, the unvouched `Other` stores
/// after them do not.
#[test]
fn on_a_relocated_image_only_vouched_stores_name_a_class() {
    let mut asm = Asm::new();
    // Direct: Derived into G, vouched; then Other into G, unvouched.
    direct_store(0x1000, G)
        .movabs_rax(va(VT_OTHER))
        .store_rax(G)
        .ret()
        .put(&mut asm);
    // Through a constructor: G2.
    F::at(0x1040).lea(1, false, G2).jmp(0x1100).put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .movabs_rax(va(VT_OTHER))
        .store_this(0)
        .ret()
        .put(&mut asm);
    let found = search(&image_with(asm, true), &tables(&[0x1000, 0x1040]));
    assert_eq!(
        classes(&found)
            .iter()
            .map(|c| (c.0, c.2.as_str()))
            .collect::<Vec<_>>(),
        vec![(G, "Derived"), (G2, "Derived")],
        "{:?}",
        found.diagnostics
    );
}

/// A store whose value is no vtable head is no vptr store, though the
/// relocations (here: none listed) vouch for it.
#[test]
fn a_store_of_a_value_that_is_no_head_is_not_a_vptr_store() {
    let mut asm = Asm::new();
    direct_store(0x1000, G)
        .lea(0, false, 0x2_0200)
        .store_rax(G + 8)
        .ret()
        .put(&mut asm);
    F::at(0x1040).lea(1, false, G2).jmp(0x1100).put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .lea(0, false, 0x2_0200)
        .store_this(8)
        .ret()
        .put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000, 0x1040]));
    assert_eq!(
        classes(&found)
            .iter()
            .map(|c| (c.0, c.2.as_str()))
            .collect::<Vec<_>>(),
        vec![(G, "Derived"), (G2, "Derived")],
        "{:?}",
        found.diagnostics
    );
    assert!(codes_of(&found, INITIALIZER_CLASS_OPEN).is_empty());
}

/// A constructor's indexed store through `this` (`mov [rcx+rdx], rax`, a
/// virtual base's vptr) of a head at subobject offset 0x10 places the
/// object at its base: `Derived` at G, its word at G + 0x10.
#[test]
fn an_indexed_store_through_this_places_a_virtual_bases_vptr() {
    let mut asm = Asm::new();
    F::at(0x1000).lea(1, false, G).jmp(0x1100).put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_DERIVED_2)
        .raw(&[0x48, 0x89, 0x04, 0x11])
        .ret()
        .put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]));
    let got = classes(&found);
    assert_eq!(
        got.iter()
            .map(|c| (c.0, c.1, c.2.as_str()))
            .collect::<Vec<_>>(),
        vec![(G, G + 0x18, "Derived")],
        "{:?}",
        found.diagnostics
    );
}

/// The initializer's own indexed image store (`mov [rdx+r8], rax` with
/// `rdx` = G) places the object the same way.
#[test]
fn an_indexed_image_store_places_a_virtual_bases_vptr() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED_2)
        .lea(2, false, G)
        .raw(&[0x4A, 0x89, 0x04, 0x02])
        .ret()
        .put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]));
    let got = classes(&found);
    assert_eq!(
        got.iter()
            .map(|c| (c.0, c.1, c.2.as_str()))
            .collect::<Vec<_>>(),
        vec![(G, G + 0x18, "Derived")],
        "{:?}",
        found.diagnostics
    );
}

// ---------------------------------------------------------------------------
// Thunks and the atexit routes
// ---------------------------------------------------------------------------

/// A call through a `jmp rel32` thunk reaches the constructor behind it.
#[test]
fn a_constructor_behind_a_jump_thunk_is_read_through_it() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(1, false, G)
        .call(0x1200)
        .ret()
        .put(&mut asm);
    F::at(0x1200).jmp(0x1300).put(&mut asm);
    F::at(0x1300)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .ret()
        .put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]));
    assert_eq!(found.claims.len(), 1, "{:?}", found.diagnostics);
    assert!(
        found.claims[0]
            .proofs
            .contains(&ProofStep::InitConstructorSummary {
                site: va(0x1000 + 7),
                constructor: va(0x1300),
                this: va(G),
            }),
        "the constructor must be the thunk's target: {:?}",
        found.claims[0].proofs
    );
}

fn atexit_import() -> Vec<PeImport> {
    vec![PeImport {
        library: "ucrtbase.dll".to_string(),
        name: ImportName::Named("_crt_atexit".to_string()),
        iat_rva: SLOT,
    }]
}

/// A call through the CRT's `atexit` import slot (`call [slot]`) is a
/// registration.
#[test]
fn a_call_through_the_atexit_import_slot_registers() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(1, false, 0x1100)
        .call_slot(SLOT)
        .ret()
        .put(&mut asm);
    F::at(0x1100).ret().put(&mut asm);
    let mut run = Run::new(tables(&[0x1000]));
    run.imports = Some(atexit_import());
    let found = run.over(&image(asm));
    assert_eq!(
        found.atexit.iter().map(|r| r.function).collect::<Vec<_>>(),
        vec![0x1100],
        "{:?}",
        found.diagnostics
    );
}

/// A call of a local `jmp [slot]` thunk to the CRT's `atexit` import is a
/// registration too.
#[test]
fn a_call_of_a_thunk_to_the_atexit_import_registers() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(1, false, 0x1100)
        .call(0x1200)
        .ret()
        .put(&mut asm);
    F::at(0x1100).ret().put(&mut asm);
    F::at(0x1200).jmp_slot(SLOT).put(&mut asm);
    let mut run = Run::new(tables(&[0x1000]));
    run.imports = Some(atexit_import());
    let found = run.over(&image(asm));
    assert_eq!(
        found.atexit.iter().map(|r| r.function).collect::<Vec<_>>(),
        vec![0x1100],
        "{:?}",
        found.diagnostics
    );
}

/// A registration through a certified wrapper carries that wrapper's own
/// certificate, and no other atexit wrapper's.
#[test]
fn a_registration_carries_the_certificate_of_its_own_wrapper() {
    let certificate = |function: u32| ProofStep::CrtEmulationCertificate {
        function: va(function),
        role: "atexit".to_string(),
        site: None,
        table: None,
        steps: 1,
    };
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(1, false, 0x1100)
        .call(WRAP)
        .ret()
        .put(&mut asm);
    F::at(0x1100).ret().put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    F::at(0x1E00).ret().put(&mut asm);
    let tables = table_of(
        CrtTableKind::CxxInit,
        Tier::Proven,
        &[0x1000],
        vec![
            // Another atexit wrapper first, so a search by role alone or by
            // anything but the function finds the wrong one.
            atexit_wrapper(0x1E00, vec![certificate(0x1E00)]),
            CrtWrapper {
                function: WRAP,
                role: CrtWrapperRole::VectorConstructorIterator,
                tier: Tier::Inferred,
                proofs: vec![certificate(0x1D00)],
            },
            atexit_wrapper(WRAP, vec![certificate(WRAP)]),
        ],
    );
    let found = search(&image(asm), &tables);
    assert_eq!(found.atexit.len(), 1, "{:?}", found.diagnostics);
    assert_eq!(
        found.atexit[0].proofs[1..].to_vec(),
        vec![certificate(WRAP)],
        "{:?}",
        found.atexit[0].proofs
    );
}

// ---------------------------------------------------------------------------
// What is open
// ---------------------------------------------------------------------------

/// A constructor that is not whole (an indirect jump before a return)
/// names no class for the global it is handed.
#[test]
fn a_constructor_that_is_not_whole_names_no_class() {
    let mut asm = Asm::new();
    F::at(0x1000).lea(1, false, G).jmp(0x1100).put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .jmp_rax()
        .put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]));
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert_eq!(open.len(), 1, "{open:?}");
}

/// An initializer that is not whole, with a vptr store, is reported open
/// at the global it stores to.
#[test]
fn an_initializer_that_is_not_whole_is_open_at_its_store() {
    let mut asm = Asm::new();
    direct_store(0x1000, G).jmp_rax().put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]));
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert_eq!(
        open.len(),
        1,
        "the store at G must be reported open: {:?}",
        found.diagnostics
    );
    assert!(open[0].contains(&format!("{:#x}", va(G))), "{}", open[0]);
}

// ---------------------------------------------------------------------------
// S4 and S0
// ---------------------------------------------------------------------------

/// A destructor store below a global's start is not compared with it.
#[test]
fn a_destructor_store_below_a_global_is_not_compared_with_it() {
    let mut asm = Asm::new();
    direct_store(0x1000, G2)
        .lea(1, false, 0x1100)
        .call(WRAP)
        .ret()
        .put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_OTHER)
        .store_rax(G2 - 8)
        .ret()
        .put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]));
    assert!(
        codes_of(&found, INITIALIZER_CLASS_CONTESTED).is_empty(),
        "{:?}",
        found.diagnostics
    );
    assert_eq!(
        classes(&found)
            .iter()
            .map(|c| (c.0, c.2.as_str()))
            .collect::<Vec<_>>(),
        vec![(G2, "Derived")]
    );
}

/// With the proof list full, the destructor's proof is not added.
#[test]
fn a_full_proof_list_takes_no_destructor_proof() {
    let max = crate::limits::MAX_DATA_PROOFS_PER_ITEM;
    // One `Derived` head per word of the object, each at its own offset.
    let heads: Vec<(u64, &'static str, i64)> = (0..max as u32)
        .map(|i| (va(0x2_0000 + 8 * i), "Derived", i64::from(8 * i)))
        .collect();
    let mut asm = Asm::new();
    let mut f = F::at(0x1000);
    for i in 0..max as u32 {
        f = f.lea(0, false, 0x2_0000 + 8 * i).store_rax(G + 8 * i);
    }
    f.lea(1, false, 0x1800).call(WRAP).ret().put(&mut asm);
    F::at(0x1800)
        .lea(0, false, 0x2_0000)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let mut run = Run::new(tables(&[0x1000]));
    run.heads = heads;
    let found = run.over(&image(asm));
    assert_eq!(found.claims.len(), 1, "{:?}", found.diagnostics);
    // The destructor did destroy it.
    assert_eq!(
        found
            .atexit
            .iter()
            .map(|r| (r.function, r.destroys))
            .collect::<Vec<_>>(),
        vec![(0x1800, Some(G))]
    );
    let proofs = &found.claims[0].proofs;
    assert_eq!(proofs.len(), max, "{:?}", classes(&found));
    assert!(
        !proofs
            .iter()
            .any(|p| matches!(p, ProofStep::InitAtexitDestructor { .. })),
        "a destructor proof was added to a full list"
    );
}

/// Only the registration of the destructor that destroys a global says
/// so; another one the same initializer registers does not.
#[test]
fn only_the_destructor_that_destroys_the_global_is_recorded_as_destroying_it() {
    let mut asm = Asm::new();
    direct_store(0x1000, G)
        .lea(1, false, 0x1100)
        .call(WRAP)
        .lea(1, false, 0x1180)
        .call(WRAP)
        .ret()
        .put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    F::at(0x1180).ret().put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]));
    assert_eq!(
        found
            .atexit
            .iter()
            .map(|r| (r.function, r.destroys))
            .collect::<Vec<_>>(),
        vec![(0x1100, Some(G)), (0x1180, None)]
    );
}

/// S0 (a relocated vptr word named by the registered destructor) is asked
/// only of an initializer that stores no vptr at all: one whose stores
/// are contested leaves the word a candidate.
#[test]
fn an_initializer_with_contested_stores_does_not_name_a_relocated_word() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_OTHER)
        .store_rax(G)
        .lea(0, false, VT_DERIVED_2)
        .store_rax(G + 0x10)
        .lea(1, false, 0x1100)
        .call(WRAP)
        .ret()
        .put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_rax(G2)
        .ret()
        .put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let mut run = Run::new(tables(&[0x1000]));
    run.words = vec![Word {
        start: G2,
        width: 8,
        target: PointerTarget::Data(VT_BASE),
    }];
    let found = run.over(&image(asm));
    assert_eq!(codes_of(&found, INITIALIZER_CLASS_CONTESTED).len(), 1);
    assert_eq!(
        classes(&found),
        vec![(
            G2,
            G2 + 8,
            "Base".to_string(),
            Tier::Candidate,
            vec!["data.relocation"]
        )]
    );
}

/// The same with an initializer that names its own global: the relocated
/// word of another stays a candidate.
#[test]
fn an_initializer_that_names_a_global_does_not_name_a_relocated_word() {
    let mut asm = Asm::new();
    direct_store(0x1000, G)
        .lea(1, false, 0x1100)
        .call(WRAP)
        .ret()
        .put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_rax(G2)
        .ret()
        .put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let mut run = Run::new(tables(&[0x1000]));
    run.words = vec![Word {
        start: G2,
        width: 8,
        target: PointerTarget::Data(VT_BASE),
    }];
    let found = run.over(&image(asm));
    assert_eq!(
        classes(&found)
            .iter()
            .map(|c| (c.0, c.2.as_str(), c.3.clone()))
            .collect::<Vec<_>>(),
        vec![
            (G, "Derived", Tier::Inferred),
            (G2, "Base", Tier::Candidate)
        ]
    );
}
