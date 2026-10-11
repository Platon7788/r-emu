//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/globals.rs` asked for (part b). The record is
//! `rdex/tests/mutants.recorded`.
//!
//! The images are laid by hand as in `tests/globals.rs` (whose builders are
//! private to it, so the few this file needs are repeated here): x64 code in
//! `.text`, vtable heads in `.rdata` handed in by hand, globals in `.data`.

#[allow(unused_imports)]
use super::*;
use crate::data_map::arbiter::Word;
use crate::data_map::globals::{Found, Inputs, Limits, find_with_heads};
use crate::diagnostics::{INITIALIZER_CLASS_CONTESTED, INITIALIZER_CLASS_OPEN};
use crate::function_map::FunctionMap;

const VT_BASE: u32 = 0x2_0100;
const VT_DERIVED: u32 = 0x2_0120;
const VT_OTHER: u32 = 0x2_0140;
/// `Derived`'s secondary vtable, at subobject offset 0x10.
const VT_DERIVED_2: u32 = 0x2_0160;
/// `Other`'s secondary vtable, at subobject offset 0x10.
const VT_OTHER_2: u32 = 0x2_0180;
/// `Third`'s secondary vtable, at subobject offset 0x20.
const VT_THIRD_3: u32 = 0x2_01A0;
const G: u32 = 0x3_0000;
const G2: u32 = 0x3_0040;
const WRAP: u32 = 0x1F00;
const UNWIND: u32 = 0x2_0300;
const PDATA: u32 = 0x4_0000;

fn heads_at(base: u64) -> Vec<(u64, &'static str, i64)> {
    vec![
        (base + u64::from(VT_BASE), "Base", 0),
        (base + u64::from(VT_DERIVED), "Derived", 0),
        (base + u64::from(VT_OTHER), "Other", 0),
        (base + u64::from(VT_DERIVED_2), "Derived", 0x10),
        (base + u64::from(VT_OTHER_2), "Other", 0x10),
        (base + u64::from(VT_THIRD_3), "Third", 0x20),
    ]
}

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

    /// `lea <reg>, [rip+target]` for rax (0), rcx (1), r9 (`REX.R`, 1).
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

    /// `mov dword ptr [rip+target], eax`.
    fn write_eax(mut self, target: u32) -> Self {
        let rel = self.rel(target, 6);
        self.bytes.extend_from_slice(&[0x89, 0x05]);
        self.bytes.extend_from_slice(&rel);
        self
    }

    /// `mov [rcx+disp8], rax`.
    fn store_this(mut self, disp: u8) -> Self {
        self.bytes.extend_from_slice(&[0x48, 0x89, 0x41, disp]);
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

    fn jmp(mut self, target: u32) -> Self {
        let rel = self.rel(target, 5);
        self.bytes.push(0xE9);
        self.bytes.extend_from_slice(&rel);
        self
    }

    /// `jmp rax`: an indirect jump, which leaves the decode open.
    fn jmp_rax(mut self) -> Self {
        self.bytes.extend_from_slice(&[0xFF, 0xE0]);
        self
    }

    fn ret(mut self) -> Self {
        self.bytes.push(0xC3);
        self
    }

    fn put(self, asm: &mut Asm) {
        asm.at(self.rva, &self.bytes);
    }
}

fn image_file(asm: Asm) -> Vec<u8> {
    let mut rdata = vec![0u8; 0x400];
    for at in [
        VT_BASE,
        VT_DERIVED,
        VT_OTHER,
        VT_DERIVED_2,
        VT_OTHER_2,
        VT_THIRD_3,
    ] {
        let o = (at - 0x2_0000) as usize;
        rdata[o..o + 8].copy_from_slice(&(BASE + 0x1000).to_le_bytes());
    }
    let u = (UNWIND - 0x2_0000) as usize;
    rdata[u..u + 4].copy_from_slice(&[1, 0, 0, 0]);
    let pdata = asm.pdata();
    let size = pdata.len() as u32;
    test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, asm.code),
            (".rdata", 0x2_0000, RDATA, rdata),
            (".data", 0x3_0000, DATA, vec![0u8; 0x4000]),
            (".pdata", PDATA, RDATA, pdata),
        ],
        &[(3, PDATA, size)],
        0x1000,
    )
}

fn image(asm: Asm) -> PeImage {
    PeImage::load(&image_file(asm)).expect("the test image loads")
}

fn tables(initializers: &[u32]) -> CrtTables {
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
            kind: CrtTableKind::CxxInit,
            start: 0x2_0200,
            end: 0x2_0208 + 8 * initializers.len() as u32,
            entries,
            tier: Tier::Proven,
            proofs: Vec::new(),
        }],
        not_found: Vec::new(),
        not_searched: Vec::new(),
        wrappers: vec![CrtWrapper {
            function: WRAP,
            role: CrtWrapperRole::Atexit,
            tier: Tier::Inferred,
            proofs: Vec::new(),
        }],
    }
}

fn search_with(image: &PeImage, initializers: &[u32], words: &[Word], base: u64) -> Found {
    let parsed = ParsedImage::new(image);
    let functions = FunctionMap::of(image, None);
    let tables = tables(initializers);
    find_with_heads(
        &Inputs {
            parsed: &parsed,
            functions: &functions,
            types: None,
            caller_types: false,
            tables: &tables,
            imports: None,
            words,
            relocated: &[],
            certificates: true,
        },
        Limits::default(),
        &heads_at(base),
        &Checkpoint::never(),
    )
    .expect("no probe")
}

fn search(asm: Asm, initializers: &[u32]) -> Found {
    search_with(&image(asm), initializers, &[], BASE)
}

/// Each claim: start, end, type, tier.
fn classes(found: &Found) -> Vec<(u32, u32, String, Tier)> {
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
            (c.start, c.end, ty, c.tier.clone())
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

/// An x64 `eh vector constructor iterator`(array, size, count, ctor, dtor).
fn iterator() -> Vec<u8> {
    vec![
        0x53, 0x56, 0x57, 0x41, 0x54, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0xCB, 0x48, 0x89, 0xD6,
        0x4C, 0x89, 0xC7, 0x4D, 0x89, 0xCC, 0x48, 0x85, 0xFF, 0x74, 0x0E, 0x48, 0x89, 0xD9, 0x41,
        0xFF, 0xD4, 0x48, 0x01, 0xF3, 0x48, 0xFF, 0xCF, 0xEB, 0xED, 0x48, 0x83, 0xC4, 0x28, 0x41,
        0x5C, 0x5F, 0x5E, 0x5B, 0xC3,
    ]
}

/// One initializer at 0x1000 calling the iterator at 0x1800 with the array
/// `G`, `size`, `count` and the element constructor at 0x1100 (`ctor`'s
/// bytes); `tail` closes the initializer.
fn iterator_image(size: u32, count: u32, ctor: F, open: bool) -> Asm {
    let mut asm = Asm::new();
    let f = F::at(0x1000)
        .lea(1, false, G)
        .edx(size)
        .r8d(count)
        .lea(1, true, 0x1100);
    if open {
        f.call(0x1800).jmp_rax().put(&mut asm);
    } else {
        f.jmp(0x1800).put(&mut asm);
    }
    ctor.put(&mut asm);
    asm.at(0x1800, &iterator());
    asm
}

const G_VA: u64 = BASE + G as u64;

// ---------------------------------------------------------------------------
// S1: what an open initializer reports
// ---------------------------------------------------------------------------

/// `s1` 1423/1424: an initializer whose decode is open but which touches
/// no global (no store, no array, no refusal, no open naming an address)
/// reports nothing: there is no global to say is open.
#[test]
fn an_open_initializer_that_touches_no_global_reports_no_open_global() {
    let mut asm = Asm::new();
    F::at(0x1000).jmp_rax().put(&mut asm);
    let found = search(asm, &[0x1000]);
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    assert_eq!(
        codes_of(&found, INITIALIZER_CLASS_OPEN),
        Vec::<String>::new(),
        "an open decode that touches no global must name no open global"
    );
}

/// `s1` 1424: an open initializer that constructs an array through the
/// certified iterator reports that array's global open, at its address.
#[test]
fn an_open_initializer_with_an_iterator_array_reports_the_array_open() {
    let ctor = F::at(0x1100).lea(0, false, VT_BASE).store_this(0).ret();
    let found = search(iterator_image(0x10, 3, ctor, true), &[0x1000]);
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert_eq!(
        open.len(),
        1,
        "the array's global must be reported open once: {open:?}"
    );
    assert!(
        open[0].contains(&format!("constructs the global at {G_VA:#x}")),
        "the open global is the array at {G_VA:#x}: {}",
        open[0]
    );
}

// ---------------------------------------------------------------------------
// S1: one start, the classes its final stores name
// ---------------------------------------------------------------------------

/// `s1` 1449: three classes at one start are contested, and the contest is
/// decided by the first two read: the third is never read or named.
#[test]
fn three_classes_at_one_start_are_contested_naming_the_first_two() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .lea(0, false, VT_OTHER_2)
        .store_rax(G + 0x10)
        .lea(0, false, VT_THIRD_3)
        .store_rax(G + 0x20)
        .ret()
        .put(&mut asm);
    let found = search(asm, &[0x1000]);
    assert!(
        found.claims.is_empty(),
        "two classes at one start claim nothing: {:?}",
        classes(&found)
    );
    let contested = codes_of(&found, INITIALIZER_CLASS_CONTESTED);
    assert_eq!(contested.len(), 1, "{contested:?}");
    assert!(
        contested[0].contains(r#"["Derived", "Other"] at one start"#),
        "the contest names exactly the first two classes read: {}",
        contested[0]
    );
}

// ---------------------------------------------------------------------------
// S1: several starts
// ---------------------------------------------------------------------------

/// `s1` 1516-1531: two starts one class equally spaced are a class array,
/// each final store a proof.
#[test]
fn two_starts_of_one_class_are_a_class_array_with_every_final_store_a_proof() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .store_rax(G + 0x10)
        .ret()
        .put(&mut asm);
    let found = search(asm, &[0x1000]);
    assert_eq!(
        classes(&found),
        vec![(
            G,
            G + 0x20,
            "Derived[2] by 0x10".to_string(),
            Tier::Inferred
        )],
        "{:?}",
        found.diagnostics
    );
    let globals: Vec<u64> = found.claims[0]
        .proofs
        .iter()
        .map(|p| match p {
            ProofStep::InitFinalStore { global, .. } => *global,
            other => panic!("only final stores prove the array: {other:?}"),
        })
        .collect();
    assert_eq!(
        globals,
        vec![G_VA, G_VA + 0x10],
        "each element's final store is a proof"
    );
}

/// `s1` 1521: two starts of two classes are no array: open.
#[test]
fn two_starts_of_two_classes_are_open_not_an_array() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .lea(0, false, VT_OTHER)
        .store_rax(G + 0x10)
        .ret()
        .put(&mut asm);
    let found = search(asm, &[0x1000]);
    assert!(
        found.claims.is_empty(),
        "starts of two classes are no array: {:?}",
        classes(&found)
    );
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert!(
        open.len() == 1 && open[0].contains("no array of one class"),
        "{open:?}"
    );
}

// ---------------------------------------------------------------------------
// The iterator's arrays: the element constructor's classes
// ---------------------------------------------------------------------------

/// `s1` 1621: a constructor storing one class's two vtables names one class.
#[test]
fn an_element_constructor_storing_one_classs_two_vtables_names_it_once() {
    let ctor = F::at(0x1100)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .lea(0, false, VT_DERIVED_2)
        .store_this(0x10)
        .ret();
    let found = search(iterator_image(0x20, 3, ctor, false), &[0x1000]);
    assert_eq!(
        classes(&found),
        vec![(
            G,
            G + 0x60,
            "Derived[3] by 0x20".to_string(),
            Tier::Inferred
        )],
        "{:?}",
        found.diagnostics
    );
}

/// `s1` 1620: a vtable stored away from its own subobject offset names no
/// element class.
#[test]
fn an_element_vtable_stored_away_from_its_offset_names_no_class() {
    let ctor = F::at(0x1100)
        .lea(0, false, VT_DERIVED_2)
        .store_this(0)
        .ret();
    let found = search(iterator_image(0x20, 3, ctor, false), &[0x1000]);
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert!(
        open.len() == 1 && open[0].contains("stores no vtable of one named class"),
        "{open:?}"
    );
}

/// `s1` 1613: the first class read does not end the reading: a later vtable
/// stored away from its offset still leaves the element unnamed.
#[test]
fn an_element_constructors_later_vtables_are_read_past_its_first_class() {
    let ctor = F::at(0x1100)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .lea(0, false, VT_BASE)
        .store_this(0x10)
        .ret();
    let found = search(iterator_image(0x20, 3, ctor, false), &[0x1000]);
    assert!(
        found.claims.is_empty(),
        "the second vtable is at the wrong offset: {:?}",
        classes(&found)
    );
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert!(
        open.len() == 1 && open[0].contains("stores no vtable of one named class"),
        "{open:?}"
    );
}

/// `s1` 1678: an array that does not fit the address space says so.
#[test]
fn an_iterator_array_past_the_top_of_the_address_space_says_it_does_not_fit() {
    let ctor = F::at(0x1100).lea(0, false, VT_BASE).store_this(0).ret();
    let mut bytes = image_file(iterator_image(0x1_0000, 0x10, ctor, false));
    let at = test_image::OPTIONAL_HEADER + 24;
    let top = 0xFFFF_FFFF_FFF0_0000u64;
    bytes[at..at + 8].copy_from_slice(&top.to_le_bytes());
    let image = PeImage::load(&bytes).expect("the loader holds the base");
    let found = search_with(&image, &[0x1000], &[], top);
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert!(
        open.len() == 1 && open[0].contains("does not fit the address space"),
        "the array's end overflows the address space: {open:?} {:?}",
        found.diagnostics
    );
}

// ---------------------------------------------------------------------------
// S0: relocated vptr words named by the atexit destructor
// ---------------------------------------------------------------------------

fn s0_image(destructor: F) -> PeImage {
    let mut asm = Asm::new();
    F::at(0x1000).lea(1, false, 0x1100).jmp(WRAP).put(&mut asm);
    destructor.put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    image(asm)
}

fn word(at: u32) -> Word {
    Word {
        start: at,
        width: 8,
        target: PointerTarget::Data(VT_BASE),
    }
}

/// `s0` 1712/1746/1782: a destructor storing into the relocated vptr words
/// of two objects names neither.
#[test]
fn s0_a_destructor_storing_into_two_objects_words_names_neither() {
    let destructor = F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_rax(G)
        .store_rax(G2)
        .ret();
    let found = search_with(&s0_image(destructor), &[0x1000], &[word(G), word(G2)], BASE);
    assert!(
        !found.claims.iter().any(|c| c.tier == Tier::Inferred),
        "two objects: no inferred claim: {:?}",
        classes(&found)
    );
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert!(
        open.len() == 1
            && open[0].contains(&format!(
                "relocated vptr words of 2 objects ({G_VA:#x}, {:#x})",
                G_VA + 0x40
            )),
        "{open:?}"
    );
}

/// `s0` 1746/1782: two stores into one object's word are one object.
#[test]
fn s0_two_stores_into_one_objects_word_are_one_object() {
    let destructor = F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_rax(G)
        .store_rax(G)
        .ret();
    let found = search_with(&s0_image(destructor), &[0x1000], &[word(G)], BASE);
    assert_eq!(
        classes(&found),
        vec![(G, G + 8, "Base".to_string(), Tier::Inferred)],
        "{:?}",
        found.diagnostics
    );
    assert_eq!(
        codes_of(&found, INITIALIZER_CLASS_OPEN),
        Vec::<String>::new()
    );
}

// ---------------------------------------------------------------------------
// The extent
// ---------------------------------------------------------------------------

/// `extent` 1827/1831/1844: a write a pointer's width past the vptr word
/// extends the global; one further does not.
#[test]
fn a_write_one_pointer_past_the_vptr_word_extends_the_global() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .write_eax(G + 0x10)
        .write_eax(G + 0x28)
        .ret()
        .put(&mut asm);
    let found = search(asm, &[0x1000]);
    assert_eq!(
        classes(&found),
        vec![(G, G + 0x14, "Derived".to_string(), Tier::Inferred)],
        "the write at +0x10 (a gap of one pointer) extends it to +0x14; the one at +0x28 does not"
    );
}

// ---------------------------------------------------------------------------
// settle
// ---------------------------------------------------------------------------

/// `settle` 1904: the contest names an array as its class, count and stride.
#[test]
fn a_contest_between_an_array_and_a_class_names_the_array() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .store_rax(G + 0x10)
        .ret()
        .put(&mut asm);
    F::at(0x1040)
        .lea(0, false, VT_OTHER)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    let found = search(asm, &[0x1000, 0x1040]);
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    let contested = codes_of(&found, INITIALIZER_CLASS_CONTESTED);
    assert!(
        contested.len() == 1 && contested[0].contains("as Derived[2] by 0x10 and Other"),
        "{contested:?}"
    );
}

/// `settle` 1926/1933: two initializers constructing one global merge their
/// proofs into the one claim.
#[test]
fn two_initializers_agreeing_on_a_global_merge_their_proofs() {
    let mut asm = Asm::new();
    for at in [0x1000, 0x1040] {
        F::at(at)
            .lea(0, false, VT_DERIVED)
            .store_rax(G)
            .ret()
            .put(&mut asm);
    }
    let found = search(asm, &[0x1000, 0x1040]);
    assert_eq!(classes(&found).len(), 1, "{:?}", found.diagnostics);
    let initializers: Vec<u64> = found.claims[0]
        .proofs
        .iter()
        .map(|p| match p {
            ProofStep::InitFinalStore { initializer, .. } => *initializer,
            other => panic!("only final stores prove it: {other:?}"),
        })
        .collect();
    assert_eq!(
        initializers,
        vec![BASE + 0x1000, BASE + 0x1040],
        "each initializer's final store is a proof of the merged claim"
    );
}

/// `settle` 1972: a class global's extent stops where the next claim starts.
#[test]
fn a_class_globals_extent_stops_at_the_next_claimed_global() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .write_eax(G + 8)
        .write_eax(G + 0x10)
        .ret()
        .put(&mut asm);
    F::at(0x1040)
        .lea(0, false, VT_OTHER)
        .store_rax(G + 0x10)
        .ret()
        .put(&mut asm);
    let found = search(asm, &[0x1000, 0x1040]);
    assert_eq!(
        classes(&found),
        vec![
            (G, G + 0x10, "Derived".to_string(), Tier::Inferred),
            (G + 0x10, G + 0x18, "Other".to_string(), Tier::Inferred),
        ],
        "the first global's run of writes to +0x14 is cut at the next claim at +0x10"
    );
}

/// `settle` 1994: a global whose end lies past the image is not claimed.
#[test]
fn an_array_ending_past_the_image_is_open() {
    let ctor = F::at(0x1100).lea(0, false, VT_BASE).store_this(0).ret();
    let found = search(iterator_image(0x1000, 0x20, ctor, false), &[0x1000]);
    assert!(
        found.claims.is_empty(),
        "an array to {:#x} ends past the image: {:?}",
        G + 0x2_0000,
        classes(&found)
    );
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert!(
        open.len() == 1 && open[0].contains("does not lie inside the image"),
        "{open:?}"
    );
}
