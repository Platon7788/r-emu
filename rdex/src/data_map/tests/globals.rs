//! The classes of the globals the initializers construct, and their static
//! `atexit` registrations (task K3e): x64 images laid by hand, the vtable
//! heads handed in by hand (no RTTI to recover), one test per rule and per
//! code, and the hostile shapes the K3b and K3d security reviews asked for.

use super::*;
use crate::data_map::arbiter::Word;
use crate::data_map::globals::{Found, Inputs, Limits, find_with_heads};
use crate::diagnostics::{
    ATEXIT_TARGET_NOT_FUNCTION, DATA_MAP_CEILING, INITIALIZER_CLASS_CONTESTED,
    INITIALIZER_CLASS_OPEN,
};
use crate::function_map::FunctionMap;

/// The data section: writable, initialised.
const DATA: u32 = 0xC000_0040;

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

fn heads() -> Vec<(u64, &'static str, i64)> {
    vec![
        (BASE + u64::from(VT_BASE), "Base", 0),
        (BASE + u64::from(VT_DERIVED), "Derived", 0),
        (BASE + u64::from(VT_OTHER), "Other", 0),
        (BASE + u64::from(VT_DERIVED_2), "Derived", 0x10),
    ]
}

/// A little x64 assembler: each function at the RVA it lands at, each one
/// a `.pdata` entry, as a compiler's would be.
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

    /// The function's bytes at `rva` (in `.text`, from 0x1000).
    fn at(&mut self, rva: u32, bytes: &[u8]) {
        let at = (rva - 0x1000) as usize;
        while self.code.len() < at + bytes.len() {
            self.code.push(0xCC);
        }
        self.code[at..at + bytes.len()].copy_from_slice(bytes);
        self.functions.push((rva, rva + bytes.len().max(1) as u32));
    }

    /// The `.pdata` section's bytes, every entry naming the unwind info at
    /// [`UNWIND`].
    fn pdata(&self) -> Vec<u8> {
        let mut functions = self.functions.clone();
        functions.sort_unstable();
        let entries: Vec<(u32, u32, u32)> =
            functions.iter().map(|&(b, e)| (b, e, UNWIND)).collect();
        test_image::pdata(&entries)
    }
}

/// The unwind info every `.pdata` entry names: version 1, nothing to undo.
const UNWIND: u32 = 0x2_0300;
/// Where `.pdata` lies.
const PDATA: u32 = 0x4_0000;

/// A function's bytes from `rva`, built instruction by instruction.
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

    /// `mov [rcx+disp8], rax`.
    fn store_this(mut self, disp: u8) -> Self {
        self.bytes.extend_from_slice(&[0x48, 0x89, 0x41, disp]);
        self
    }

    /// `mov dword ptr [rcx+disp8], eax`.
    fn write_this(mut self, disp: u8) -> Self {
        self.bytes.extend_from_slice(&[0x89, 0x41, disp]);
        self
    }

    /// `mov edx, imm32` / `mov r8d, imm32`.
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

    fn ret(mut self) -> Self {
        self.bytes.push(0xC3);
        self
    }

    fn put(self, asm: &mut Asm) {
        asm.at(self.rva, &self.bytes);
    }
}

/// The x64 image: `.text` from `asm`, `.rdata` at 0x20000 (the vtables'
/// words point into `.text`), `.data` at 0x30000.
fn image(asm: Asm) -> PeImage {
    PeImage::load(&image_file(asm)).expect("the test image loads")
}

/// [`image`]'s file bytes.
fn image_file(asm: Asm) -> Vec<u8> {
    let mut rdata = vec![0u8; 0x400];
    for at in [VT_BASE, VT_DERIVED, VT_OTHER, VT_DERIVED_2] {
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

/// The `__xc` table holding `initializers`, Proven.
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

/// Run the search over `image` with `tables`, the relocated `words`.
fn search(image: &PeImage, tables: &CrtTables, words: &[Word], limits: Limits) -> Found {
    let parsed = ParsedImage::new(image);
    let functions = FunctionMap::of(image, None);
    find_with_heads(
        &Inputs {
            parsed: &parsed,
            functions: &functions,
            types: None,
            caller_types: false,
            tables,
            imports: None,
            words,
            relocated: &[],
            certificates: true,
        },
        limits,
        &heads(),
        &Checkpoint::never(),
    )
    .expect("no probe")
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

#[test]
fn s1_the_last_direct_vptr_store_names_the_class() {
    let mut asm = Asm::new();
    // Base's head, then Derived's, then a field.
    F::at(0x1000)
        .lea(0, false, VT_BASE)
        .store_rax(G)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]), &[], Limits::default());
    assert_eq!(
        classes(&found),
        vec![(
            G,
            G + 8,
            "Derived".to_string(),
            Tier::Inferred,
            vec!["init.final-store"]
        )]
    );
    let constructed = &found.constructs[&0x1000];
    assert_eq!(constructed.len(), 1);
    assert_eq!(constructed[0].global, G);
    assert_eq!(constructed[0].exactness, ClassExactness::Exact);
}

#[test]
fn s1_a_constructor_one_hop_deep_is_read_through_its_summary() {
    let mut asm = Asm::new();
    // The initializer: `lea rcx, [G]; jmp ctor` — a tail call.
    F::at(0x1000).lea(1, false, G).jmp(0x1100).put(&mut asm);
    // The constructor: Base's head, a field, then Derived's head and its
    // secondary one at this + 0x10.
    F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_this(0)
        .write_this(8)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .lea(0, false, VT_DERIVED_2)
        .store_this(0x10)
        .ret()
        .put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]), &[], Limits::default());
    let got = classes(&found);
    assert_eq!(got.len(), 1, "{got:?}");
    // The object runs from its vptr through the secondary one at 0x10.
    assert_eq!(
        (got[0].0, got[0].1, got[0].2.as_str()),
        (G, G + 0x18, "Derived")
    );
    assert!(got[0].4.contains(&"init.constructor-summary"), "{got:?}");
}

#[test]
fn pe0251_a_constructor_that_hands_this_on_after_its_last_store_is_open() {
    let mut asm = Asm::new();
    F::at(0x1000).lea(1, false, G).jmp(0x1100).put(&mut asm);
    // Stores Base, then hands `this` to 0x1200, which stores Derived: two
    // hops.
    F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_this(0)
        .jmp(0x1200)
        .put(&mut asm);
    F::at(0x1200)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .ret()
        .put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]), &[], Limits::default());
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    let open = codes_of(&found, INITIALIZER_CLASS_OPEN);
    assert_eq!(open.len(), 1, "{open:?}");
    assert!(open[0].contains("deeper than one hop"), "{}", open[0]);
}

#[test]
fn a_call_that_takes_no_this_after_the_last_store_is_no_hop() {
    let mut asm = Asm::new();
    F::at(0x1000).lea(1, false, G).jmp(0x1100).put(&mut asm);
    // `rcx` still holds `this` at the call of a function that stores
    // nothing through it: not a hop.
    F::at(0x1100)
        .lea(0, false, VT_DERIVED)
        .store_this(0)
        .call(0x1200)
        .ret()
        .put(&mut asm);
    F::at(0x1200).ret().put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]), &[], Limits::default());
    assert_eq!(classes(&found).len(), 1, "{:?}", found.diagnostics);
}

#[test]
fn hostile_a_deep_constructor_chain_costs_two_levels_and_is_refused() {
    // 400 constructors, each storing a head and handing `this` to the next.
    let mut asm = Asm::new();
    F::at(0x1000).lea(1, false, G).jmp(0x2000).put(&mut asm);
    for i in 0..400u32 {
        let at = 0x2000 + 0x20 * i;
        F::at(at)
            .lea(0, false, VT_BASE)
            .store_this(0)
            .jmp(at + 0x20)
            .put(&mut asm);
    }
    F::at(0x2000 + 0x20 * 400).ret().put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]), &[], Limits::default());
    assert!(found.claims.is_empty());
    assert_eq!(codes_of(&found, INITIALIZER_CLASS_OPEN).len(), 1);
    // The initializer, its constructor and that one's callee: three short
    // functions, never the chain.
    assert!(found.steps <= 16, "{} steps", found.steps);
}

#[test]
fn pe0252_two_initializers_that_construct_one_global_as_different_classes() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    F::at(0x1040)
        .lea(0, false, VT_OTHER)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    let found = search(
        &image(asm),
        &tables(&[0x1000, 0x1040]),
        &[],
        Limits::default(),
    );
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    let contested = codes_of(&found, INITIALIZER_CLASS_CONTESTED);
    assert_eq!(contested.len(), 1, "{contested:?}");
    assert!(
        contested[0].contains("Derived") && contested[0].contains("Other"),
        "{}",
        contested[0]
    );
}

#[test]
fn hostile_many_initializers_storing_to_one_global_are_one_claim_within_the_ceilings() {
    let count = 600u32;
    let mut asm = Asm::new();
    let mut initializers = Vec::new();
    for i in 0..count {
        let at = 0x2000 + 0x20 * i;
        F::at(at)
            .lea(0, false, VT_DERIVED)
            .store_rax(G)
            .ret()
            .put(&mut asm);
        initializers.push(at);
    }
    let found = search(&image(asm), &tables(&initializers), &[], Limits::default());
    assert_eq!(classes(&found).len(), 1);
    assert_eq!(found.constructs.len(), count as usize);
    // Every proof list stays under its ceiling.
    assert!(found.claims[0].proofs.len() <= crate::limits::MAX_DATA_PROOFS_PER_ITEM);
    // A smaller initializer ceiling stops the reading and says so.
    let limits = Limits {
        initializers: 100,
        ..Limits::default()
    };
    let mut asm = Asm::new();
    for &at in &initializers {
        F::at(at)
            .lea(0, false, VT_DERIVED)
            .store_rax(G)
            .ret()
            .put(&mut asm);
    }
    let found = search(&image(asm), &tables(&initializers), &[], limits);
    let ceiling = codes_of(&found, DATA_MAP_CEILING);
    assert_eq!(ceiling.len(), 1, "{ceiling:?}");
    assert!(
        ceiling[0].contains("MAX_DATA_INITIALIZERS") && ceiling[0].contains("600"),
        "{}",
        ceiling[0]
    );
    assert!(matches!(
        found.partial.as_slice(),
        [PartialReason::Ceiling {
            limit: "MAX_DATA_INITIALIZERS",
            cap: 100,
            reached: 600
        }]
    ));
    // The step budget bounds the work whatever the count.
    let limits = Limits {
        steps: 50,
        ..Limits::default()
    };
    let mut asm = Asm::new();
    for &at in &initializers {
        F::at(at)
            .lea(0, false, VT_DERIVED)
            .store_rax(G)
            .ret()
            .put(&mut asm);
    }
    let found = search(&image(asm), &tables(&initializers), &[], limits);
    assert!(found.steps <= 50 + 8, "{} steps", found.steps);
    assert!(
        codes_of(&found, DATA_MAP_CEILING)
            .iter()
            .any(|m| m.contains("MAX_INITIALIZER_FLOW_STEPS")),
        "{:?}",
        found.diagnostics
    );
}

#[test]
fn hostile_an_initializer_table_pointing_into_itself_is_no_code() {
    // Every slot names the table itself, in `.rdata`.
    let asm = Asm::new();
    let found = search(
        &image(asm),
        &tables(&[0x2_0200, 0x2_0208, 0x2_0210]),
        &[],
        Limits::default(),
    );
    assert!(found.claims.is_empty());
    assert!(found.atexit.is_empty());
    assert!(found.steps == 0, "{} steps", found.steps);
}

#[test]
fn atexit_registrations_and_pe0253() {
    let mut asm = Asm::new();
    // Registers the destructor at 0x1100 through the certified wrapper, by
    // a call and by a tail jump; then hands it a data address.
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .lea(1, false, 0x1100)
        .call(WRAP)
        .lea(1, false, G2)
        .jmp(WRAP)
        .put(&mut asm);
    // The destructor stores Derived's head back into G: S4.
    F::at(0x1100)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]), &[], Limits::default());
    let registered: Vec<(u32, Option<u32>)> = found
        .atexit
        .iter()
        .map(|r| (r.function, r.destroys))
        .collect();
    assert_eq!(registered, vec![(0x1100, Some(G))]);
    assert_eq!(
        found.atexit[0]
            .proofs
            .iter()
            .map(ProofStep::rule_id)
            .collect::<Vec<_>>(),
        vec!["init.atexit-call"]
    );
    assert_eq!(found.registers[&0x1000], vec![0x1100]);
    let refused = codes_of(&found, ATEXIT_TARGET_NOT_FUNCTION);
    assert_eq!(refused.len(), 1, "{refused:?}");
    let got = classes(&found);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].4, vec!["init.final-store", "init.atexit-destructor"]);
}

#[test]
fn pe0252_an_atexit_destructor_that_stores_an_unrelated_class() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .lea(1, false, 0x1100)
        .jmp(WRAP)
        .put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_OTHER)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let found = search(&image(asm), &tables(&[0x1000]), &[], Limits::default());
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    assert_eq!(codes_of(&found, INITIALIZER_CLASS_CONTESTED).len(), 1);
}

#[test]
fn a_relocated_vptr_word_with_its_atexit_destructor_and_alone() {
    let mut asm = Asm::new();
    // The compiler wrote G's vptr; the initializer only writes a field and
    // registers the destructor, which stores Base's head back.
    F::at(0x1000).lea(1, false, 0x1100).jmp(WRAP).put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_rax(G)
        .ret()
        .put(&mut asm);
    F::at(WRAP).ret().put(&mut asm);
    let word = |at: u32| Word {
        start: at,
        width: 8,
        target: PointerTarget::Data(VT_BASE),
    };
    let found = search(
        &image(asm),
        &tables(&[0x1000]),
        &[word(G), word(G2)],
        Limits::default(),
    );
    assert_eq!(
        classes(&found),
        vec![
            (
                G,
                G + 8,
                "Base".to_string(),
                Tier::Inferred,
                vec!["data.relocation", "init.atexit-destructor"]
            ),
            // No initializer accounts for G2's word: a candidate only.
            (
                G2,
                G2 + 8,
                "Base".to_string(),
                Tier::Candidate,
                vec!["data.relocation"]
            ),
        ]
    );
}

/// An x64 `eh vector constructor iterator`(array, size, count, ctor, dtor).
fn iterator() -> Vec<u8> {
    vec![
        0x53, // push rbx
        0x56, // push rsi
        0x57, // push rdi
        0x41, 0x54, // push r12
        0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
        0x48, 0x89, 0xCB, // mov rbx, rcx
        0x48, 0x89, 0xD6, // mov rsi, rdx
        0x4C, 0x89, 0xC7, // mov rdi, r8
        0x4D, 0x89, 0xCC, // mov r12, r9
        0x48, 0x85, 0xFF, // loop: test rdi, rdi
        0x74, 0x0E, // jz done
        0x48, 0x89, 0xD9, // mov rcx, rbx
        0x41, 0xFF, 0xD4, // call r12
        0x48, 0x01, 0xF3, // add rbx, rsi
        0x48, 0xFF, 0xCF, // dec rdi
        0xEB, 0xED, // jmp loop
        0x48, 0x83, 0xC4, 0x28, // done: add rsp, 28h
        0x41, 0x5C, // pop r12
        0x5F, // pop rdi
        0x5E, // pop rsi
        0x5B, // pop rbx
        0xC3, // ret
    ]
}

#[test]
fn a_certified_vector_constructor_iterator_makes_a_class_array() {
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(1, false, G)
        .edx(0x10)
        .r8d(3)
        .lea(1, true, 0x1100)
        .jmp(0x1800)
        .put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_this(0)
        .ret()
        .put(&mut asm);
    asm.at(0x1800, &iterator());
    let found = search(&image(asm), &tables(&[0x1000]), &[], Limits::default());
    assert_eq!(
        classes(&found),
        vec![(
            G,
            G + 0x30,
            "Base[3] by 0x10".to_string(),
            Tier::Inferred,
            vec!["crt.emulation-certificate", "init.constructor-summary"]
        )]
    );
    assert_eq!(
        found
            .wrappers
            .iter()
            .map(|w| (w.function, w.role))
            .collect::<Vec<_>>(),
        vec![(0x1800, CrtWrapperRole::VectorConstructorIterator)]
    );
}

#[test]
fn hostile_an_image_near_the_top_of_the_address_space_does_not_overflow() {
    // The image at the top of the 64-bit space, a head whose subobject
    // offset does not fit below its store.
    let mut asm = Asm::new();
    F::at(0x1000)
        .lea(0, false, VT_DERIVED)
        .store_rax(G)
        .lea(1, false, G)
        .jmp(0x1100)
        .put(&mut asm);
    F::at(0x1100)
        .lea(0, false, VT_BASE)
        .store_this(0x7F)
        .ret()
        .put(&mut asm);
    let mut bytes = image_file(asm);
    let at = test_image::OPTIONAL_HEADER + 24;
    // `base + SizeOfImage` (0x41000) fits, within a few pages of the top.
    let top = 0xFFFF_FFFF_FFF0_0000u64;
    bytes[at..at + 8].copy_from_slice(&top.to_le_bytes());
    let image = PeImage::load(&bytes).expect("the loader holds the base");
    let parsed = ParsedImage::new(&image);
    let functions = FunctionMap::of(&image, None);
    let tables = tables(&[0x1000]);
    let heads: Vec<(u64, &str, i64)> = vec![
        (top.wrapping_add(u64::from(VT_BASE)), "Base", 0),
        (
            top.wrapping_add(u64::from(VT_DERIVED)),
            "Derived",
            0x7FFF_FFFF_FFFF_FFFF,
        ),
    ];
    let found = find_with_heads(
        &Inputs {
            parsed: &parsed,
            functions: &functions,
            types: None,
            caller_types: false,
            tables: &tables,
            imports: None,
            words: &[],
            relocated: &[],
            certificates: true,
        },
        Limits::default(),
        &heads,
        &Checkpoint::never(),
    )
    .expect("no probe");
    // Derived's offset does not fit below its store: refused by a code,
    // never a panic.
    assert!(found.claims.is_empty(), "{:?}", classes(&found));
    assert!(
        !codes_of(&found, INITIALIZER_CLASS_OPEN).is_empty(),
        "{:?}",
        found.diagnostics
    );
}

/// The K3e security review: the work past the decode is charged too. One
/// initializer constructs 120 class arrays through the certified iterator
/// and registers a destructor that stores 120 vptrs: comparing every store
/// with every global is 120 x 120 units, which no ceiling on the results
/// bounds. Under a small `MAX_DATA_GLOBALS_WORK` the comparing stops at the
/// budget with a `PE0259` naming the units spent, the globals left
/// undecided are not claimed, and the map is partial.
#[test]
fn hostile_globals_times_destructor_stores_is_charged_to_the_work_budget() {
    let arrays = 120u32;
    let build = || {
        let mut asm = Asm::new();
        let mut f = F::at(0x8000);
        for i in 0..arrays {
            f = f
                .lea(1, false, G + 0x30 * i)
                .edx(0x10)
                .r8d(3)
                .lea(1, true, 0x6000)
                .call(0x6100);
        }
        f.lea(1, false, 0x7000).jmp(WRAP).put(&mut asm);
        F::at(0x6000)
            .lea(0, false, VT_BASE)
            .store_this(0)
            .ret()
            .put(&mut asm);
        asm.at(0x6100, &iterator());
        let mut d = F::at(0x7000);
        for _ in 0..arrays {
            d = d.lea(0, false, VT_BASE).store_rax(G);
        }
        d.ret().put(&mut asm);
        F::at(WRAP).ret().put(&mut asm);
        image(asm)
    };
    let limits = Limits {
        bytes: 0x4000,
        ..Limits::default()
    };
    // Unbounded but for the default budget: every array compared with
    // every destructor store.
    let found = search(&build(), &tables(&[0x8000]), &[], limits);
    assert_eq!(
        found.claims.len(),
        arrays as usize,
        "{:?}",
        found.diagnostics
    );
    // Counted where each comparison is made, not where it is charged.
    assert!(
        found.compared >= u64::from(arrays * arrays),
        "{} compared",
        found.compared
    );
    // A budget a tenth of that stops the comparing there.
    let budget = u64::from(arrays * arrays) / 10;
    let found = search(
        &build(),
        &tables(&[0x8000]),
        &[],
        Limits {
            work: budget,
            ..limits
        },
    );
    assert!(found.work <= budget, "{} units past {budget}", found.work);
    // The comparisons themselves stop at the budget: a check outside the
    // innermost loop (one charge per global or per destructor) would let
    // them run to 120 x 120 here.
    assert!(
        found.compared <= budget,
        "{} compared past {budget}",
        found.compared
    );
    assert!(found.claims.len() < arrays as usize);
    let ceiling = codes_of(&found, DATA_MAP_CEILING);
    assert!(
        ceiling
            .iter()
            .any(|m| m.contains("MAX_DATA_GLOBALS_WORK") && m.contains(&format!("({budget})"))),
        "{ceiling:?}"
    );
    assert!(found.partial.iter().any(|p| matches!(
        p,
        PartialReason::Ceiling {
            limit: "MAX_DATA_GLOBALS_WORK",
            ..
        }
    )));
}

/// Task K3h: the `data_map` fuzz target's seeds from this module's images:
/// the code of its hostile initializers, which the fuzzer can wire to a CRT
/// table.
pub(super) fn fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut chain = Asm::new();
    F::at(0x1000).lea(1, false, G).jmp(0x2000).put(&mut chain);
    for i in 0..400u32 {
        let at = 0x2000 + 0x20 * i;
        F::at(at)
            .lea(0, false, VT_BASE)
            .store_this(0)
            .jmp(at + 0x20)
            .put(&mut chain);
    }
    F::at(0x2000 + 0x20 * 400).ret().put(&mut chain);
    let mut many = Asm::new();
    for i in 0..600u32 {
        F::at(0x2000 + 0x20 * i)
            .lea(0, false, VT_DERIVED)
            .store_rax(G)
            .ret()
            .put(&mut many);
    }
    let mut arrays = Asm::new();
    let mut f = F::at(0x8000);
    for i in 0..120u32 {
        f = f
            .lea(1, false, G + 0x30 * i)
            .edx(0x10)
            .r8d(3)
            .lea(1, true, 0x6000)
            .call(0x6100);
    }
    f.lea(1, false, 0x7000).jmp(WRAP).put(&mut arrays);
    F::at(0x6000)
        .lea(0, false, VT_BASE)
        .store_this(0)
        .ret()
        .put(&mut arrays);
    arrays.at(0x6100, &iterator());
    let mut d = F::at(0x7000);
    for _ in 0..120 {
        d = d.lea(0, false, VT_BASE).store_rax(G);
    }
    d.ret().put(&mut arrays);
    F::at(WRAP).ret().put(&mut arrays);
    vec![
        ("hostile-globals-deep-constructor-chain", image_file(chain)),
        (
            "hostile-globals-many-initializers-one-global",
            image_file(many),
        ),
        (
            "hostile-globals-arrays-times-destructor-stores",
            image_file(arrays),
        ),
    ]
}
