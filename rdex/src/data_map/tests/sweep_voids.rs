//! Task K3h-d: the tests the mutation sweep asked for, for the mutants
//! its first run left void (a link or disk failure) and a second run
//! measured. The record is `rdex/tests/mutants.recorded`.

#[allow(unused_imports)]
use super::*;

use crate::data_map::certificate::{self, Role, Verdict};
use crate::data_map::crt;
use crate::data_map::globals::{self, Limits};
use crate::diagnostics::{INITIALIZER_CLASS_CONTESTED, INITIALIZER_CLASS_OPEN};
use crate::function_map::FunctionMap;
use crate::limits::MAX_CERTIFICATE_STEPS;
use crate::pe_imports::{ImportName, PeImport};
use crate::rtti::{
    Abi, BaseOffset, BaseRef, Class, ClassHierarchy, ClassId, HierarchyStatus, MsvcHeader,
    RttilessVTable, Slot, SlotKind, SymbolSource, TypeDescriptorId, TypeInfo, VTable, VTableEnd,
    VTableHeader, VTableId, VTableKind,
};
use crate::sandbox::Sandbox;

fn rel(target: u32, next: u32) -> [u8; 4] {
    ((i64::from(target) - i64::from(next)) as i32).to_le_bytes()
}

// ===========================================================================
// certificate.rs: the run's instruction count (`Sandbox::run`)
// ===========================================================================

/// A correct x64 vector constructor iterator's body: three calls of `r9`,
/// `rcx` stepped by 0x18 between them.
const VECTOR_TAIL: &[u8] = &[
    0x41, 0xFF, 0xD1, // call r9
    0x48, 0x83, 0xC1, 0x18, // add rcx, 18h
    0x41, 0xFF, 0xD1, // call r9
    0x48, 0x83, 0xC1, 0x18, // add rcx, 18h
    0x41, 0xFF, 0xD1, // call r9
    0xC3, // ret
];

/// The vector constructor certificate of `nops` `nop`s then [`VECTOR_TAIL`],
/// at RVA 0x1000 of an x64 image.
fn vector_with_nops(nops: usize) -> Verdict {
    let mut code = vec![0x90u8; nops];
    code.extend_from_slice(VECTOR_TAIL);
    let image = test_image::build(true, &[(".text", 0x1000, CODE, code)], &[], 0x1000);
    let sandbox = match Sandbox::new(&image, Some(&[])) {
        Ok(sandbox) => sandbox,
        Err(verdict) => panic!("the sandbox fits the test image: {verdict:?}"),
    };
    certificate::certify_vector_constructor(&sandbox, image.base() + 0x1000, &Checkpoint::never())
        .expect("no probe")
}

/// The run is started with a count of `MAX_CERTIFICATE_STEPS + 1`, so the
/// hook sees the instruction one past the budget and ends the run there:
/// the work meter counts that step.
#[test]
fn a_run_past_the_step_budget_meters_one_step_past_it() {
    let Verdict::Certified { steps: tail, .. } = vector_with_nops(0) else {
        panic!("the tail alone is certified: {:?}", vector_with_nops(0));
    };
    let fill = (MAX_CERTIFICATE_STEPS - tail) as usize;
    let (verdict, work) = crate::work_meter::measure(|| vector_with_nops(fill + 1));
    assert_eq!(
        verdict,
        Verdict::Budget {
            limit: "MAX_CERTIFICATE_STEPS",
            cap: MAX_CERTIFICATE_STEPS,
            reached: MAX_CERTIFICATE_STEPS
        },
        "one instruction more than the budget is past it"
    );
    assert_eq!(
        work.emulated,
        MAX_CERTIFICATE_STEPS + 1,
        "the run's count lets the hook see the step one past MAX_CERTIFICATE_STEPS, which ends it"
    );
    let (verdict, work) = crate::work_meter::measure(|| vector_with_nops(fill));
    assert_eq!(
        verdict,
        Verdict::Certified {
            role: Role::VectorConstructor,
            steps: MAX_CERTIFICATE_STEPS
        }
    );
    assert_eq!(
        work.emulated, MAX_CERTIFICATE_STEPS,
        "a run of exactly the budget meters exactly the budget"
    );
}

// ===========================================================================
// crt.rs: only executable sections are decoded (`consumer_calls`)
// ===========================================================================

/// An x64 image: `.text` of `ret`s, `.rdata` at 0x2000 holding the
/// `_initterm` slot at 0x2000 and a table's slot at 0x2108, and a third
/// section at 0x3000 of `characteristics` whose first bytes are the call
/// `_initterm(0x2100, 0x2110)`; the consumer search's tables.
fn consumer_in_third_section(characteristics: u32) -> Vec<(CrtTableKind, u32, u32, Tier)> {
    let at = 0x3000u32;
    let mut bytes = vec![0x48, 0x8D, 0x0D]; // lea rcx, [rip+0x2100]
    bytes.extend_from_slice(&rel(0x2100, at + 7));
    bytes.extend_from_slice(&[0x48, 0x8D, 0x15]); // lea rdx, [rip+0x2110]
    bytes.extend_from_slice(&rel(0x2110, at + 14));
    bytes.extend_from_slice(&[0xFF, 0x15]); // call [rip+0x2000]
    bytes.extend_from_slice(&rel(0x2000, at + 20));
    bytes.resize(0x100, 0xC3);
    let mut rdata = vec![0u8; 0x300];
    put(&mut rdata, 0x108, &(BASE + 0x1040).to_le_bytes());
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x200]),
            (".rdata", 0x2000, RDATA, rdata),
            (".third", 0x3000, characteristics, bytes),
        ],
        &[],
        0x1000,
    );
    let imports = vec![PeImport {
        library: "ucrtbase.dll".to_string(),
        name: ImportName::Named("_initterm".to_string()),
        iat_rva: 0x2000,
    }];
    let functions = FunctionMap::of(&image, None);
    let found = crt::find(
        &crt::Inputs {
            image: &image,
            functions: &functions,
            imports: Some(&imports),
            groups: &[],
            pogo: false,
            tables: &[],
            width: 8,
            relocated: &[],
            certificates: false,
            named: &[],
        },
        &Checkpoint::never(),
    )
    .expect("no probe");
    found
        .tables
        .found
        .iter()
        .map(|t| (t.kind, t.start, t.end, t.tier.clone()))
        .collect()
}

#[test]
fn a_consumer_call_in_a_data_section_is_not_decoded() {
    assert_eq!(
        consumer_in_third_section(CODE),
        vec![(CrtTableKind::CxxInit, 0x2100, 0x2110, Tier::Inferred)],
        "the control: in a code section the call names the table"
    );
    assert_eq!(
        consumer_in_third_section(RDATA),
        Vec::new(),
        "a section neither MEM_EXECUTE nor CNT_CODE is not decoded, so the bytes there that read as the call name no table"
    );
}

// ===========================================================================
// references.rs: an unpaired surrogate inside an unterminated run (`read_wide`)
// ===========================================================================

/// An unpaired low surrogate in the middle of an unterminated UTF-16 run
/// is an invalid unit, not a cut at the end of what was read: no run.
#[test]
fn an_unpaired_surrogate_inside_an_unterminated_wide_run_makes_no_run() {
    let wide = |units: &[u16]| -> Vec<u8> { units.iter().flat_map(|u| u.to_le_bytes()).collect() };
    let run = |units: &[u16]| -> Vec<String> {
        let mut rdata = Vec::new();
        put(&mut rdata, 0x10, &wide(units));
        rdata.resize(0x40, 0);
        let image = test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, Code::new().lea_rcx(0x2010).done()),
                (".rdata", 0x2000, RDATA, rdata),
            ],
            &[],
            0x1000,
        );
        let ceilings = Ceilings {
            string_bytes: 8,
            ..Ceilings::default()
        };
        let mut diagnostics = Diagnostics::new();
        let mut partial = Vec::new();
        let parsed = ParsedImage::new(&image);
        let checkpoint = Checkpoint::never();
        let scanned = crate::data_map::references::scan(
            &parsed,
            &ceilings,
            &checkpoint,
            &mut diagnostics,
            &mut partial,
        )
        .expect("no probe");
        crate::data_map::references::gather(
            &parsed,
            scanned,
            &[],
            true,
            &ceilings,
            &checkpoint,
            &mut diagnostics,
            &mut partial,
        )
        .expect("no probe");
        diagnostics
            .by_code(STRING_UNTERMINATED)
            .iter()
            .map(|d| d.message.clone())
            .collect()
    };
    assert_eq!(
        run(&[0x41, 0x42, 0x43, 0x44, 0x45]).len(),
        1,
        "the control: four valid units past the cap are an unterminated run"
    );
    let got = run(&[0x41, 0x42, 0xDC00, 0x43, 0x45]);
    assert!(
        got.is_empty(),
        "a lone low surrogate in the middle of the units read is invalid, so there is no UTF-16 run: {got:?}"
    );
}

// ===========================================================================
// sources.rs: the zero fill ends at the section's end (`Layout::value_at`)
// ===========================================================================

#[test]
fn the_byte_at_a_sections_end_is_not_its_zero_fill() {
    let layout = Layout {
        sections: vec![(0x1000, 0x1800, 0x2000, false)],
        origin: ValueOrigin::File,
    };
    assert_eq!(layout.value_at(0x17FF), ValueOrigin::File);
    assert_eq!(layout.value_at(0x1800), ValueOrigin::ZeroFill);
    assert_eq!(layout.value_at(0x1FFF), ValueOrigin::ZeroFill);
    assert_eq!(
        layout.value_at(0x2000),
        ValueOrigin::File,
        "the section's end is past its zero fill"
    );
}

// ===========================================================================
// globals.rs: images, types and the search
// ===========================================================================

const GDATA: u32 = 0xC000_0040;
const VT_A: u32 = 0x2_0100;
const VT_B: u32 = 0x2_0120;
const VT_C: u32 = 0x2_0140;
const G: u32 = 0x3_0000;
const WRAP: u32 = 0x1F00;
const UNWIND: u32 = 0x2_0300;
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
        rel(target, self.here() + len)
    }

    /// `lea rax, [rip+target]` (`reg` 0) or `lea rcx, [rip+target]` (1).
    fn lea(mut self, reg: u8, target: u32) -> Self {
        let rel = self.rel(target, 7);
        self.bytes
            .extend_from_slice(&[0x48, 0x8D, 0x05 | (reg << 3)]);
        self.bytes.extend_from_slice(&rel);
        self
    }

    /// `lea cx, [rip+target]`: a 16-bit destination.
    fn lea_cx(mut self, target: u32) -> Self {
        let rel = self.rel(target, 7);
        self.bytes.extend_from_slice(&[0x66, 0x8D, 0x0D]);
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
}

/// The x64 image of `functions`: `.text` from 0x1000, `.rdata` at 0x20000
/// (the vtables' words point into `.text`), `.data` at 0x30000, `.pdata`.
fn globals_image(functions: Vec<F>) -> PeImage {
    let mut code = vec![0xCCu8; 0x1000];
    let mut entries = Vec::new();
    for f in &functions {
        let at = (f.rva - 0x1000) as usize;
        if code.len() < at + f.bytes.len() {
            code.resize(at + f.bytes.len(), 0xCC);
        }
        code[at..at + f.bytes.len()].copy_from_slice(&f.bytes);
        entries.push((f.rva, f.rva + f.bytes.len().max(1) as u32, UNWIND));
    }
    entries.sort_unstable();
    let pdata = test_image::pdata(&entries);
    let mut rdata = vec![0u8; 0x400];
    for at in [VT_A, VT_B, VT_C] {
        let o = (at - 0x2_0000) as usize;
        rdata[o..o + 8].copy_from_slice(&(BASE + 0x1000).to_le_bytes());
    }
    let u = (UNWIND - 0x2_0000) as usize;
    rdata[u..u + 4].copy_from_slice(&[1, 0, 0, 0]);
    let size = pdata.len() as u32;
    let file = test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2_0000, RDATA, rdata),
            (".data", 0x3_0000, GDATA, vec![0u8; 0x4000]),
            (".pdata", PDATA, RDATA, pdata),
        ],
        &[(3, PDATA, size)],
        0x1000,
    );
    PeImage::load(&file).expect("the test image loads")
}

/// The `__xc` table holding `initializers`, Proven, and the certified
/// `atexit` wrapper at [`WRAP`].
fn initializer_tables(initializers: &[u32]) -> CrtTables {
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

/// A TypeInfo of `classes`, each `(name, direct bases by id)`, with
/// `vtables` (`(rva, class id)`) and `rttiless` (`(rva, classes)`).
fn types(
    classes: &[(&str, &[u32])],
    vtables: &[(u32, u32)],
    rttiless: &[(u32, &[&str])],
) -> TypeInfo {
    let classes: Vec<Class> = classes
        .iter()
        .zip(0u32..)
        .map(|((name, bases), id)| Class {
            id: ClassId(id),
            abi: Abi::Msvc,
            name: format!("class {name}"),
            raw_name: format!(".?AV{name}@@"),
            type_descriptor: TypeDescriptorId(id),
            type_descriptor_va: 0,
            bases: bases
                .iter()
                .map(|&b| BaseRef {
                    base: ClassId(b),
                    offset: BaseOffset::Fixed(0),
                    is_virtual: false,
                    is_public: Some(true),
                    is_ambiguous: false,
                    is_visible: true,
                    priv_or_prot_in_complete_object: false,
                    virtual_base_of_contained_object: false,
                    raw_attributes: 0,
                    depth: 1,
                    descriptor_va: None,
                })
                .collect(),
            is_multiple_inheritance: false,
            is_virtual_inheritance: false,
            is_ambiguous_hierarchy: false,
            is_diamond: false,
            has_repeated_base: false,
            raw_hierarchy_flags: Some(0),
            hierarchy_status: HierarchyStatus::Complete,
            vtables: Vec::new(),
            rtti_objects: Vec::new(),
        })
        .collect();
    let slot = Slot {
        va: BASE + 0x1000,
        kind: SlotKind::FunctionEntry,
        symbol: None,
    };
    let vtables = vtables
        .iter()
        .zip(0u32..)
        .map(|(&(rva, class), id)| {
            let va = BASE + u64::from(rva);
            VTable {
                id: VTableId(id),
                va,
                abi: Abi::Msvc,
                class: Some(ClassId(class)),
                for_base: None,
                subobject_offset: 0,
                constructor_displacement: None,
                kind: VTableKind::Complete,
                slots: vec![slot.clone()],
                ended_by: VTableEnd::SectionEnd,
                header: VTableHeader::Msvc(MsvcHeader {
                    col_va: va + 0x100,
                    signature: 1,
                    offset: 0,
                    cd_offset: 0,
                    type_descriptor_va: 0,
                    class_hierarchy_descriptor_va: 0,
                }),
                symbol: None,
                symbol_source: SymbolSource::Computed,
                symbol_va: va,
                demangled: None,
                section: ".rdata".into(),
            }
        })
        .collect();
    let rttiless = rttiless
        .iter()
        .map(|&(rva, names)| RttilessVTable {
            va: BASE + u64::from(rva),
            classes: names.iter().map(|c| c.to_string()).collect(),
            for_bases: Vec::new(),
            symbols: Vec::new(),
            slots: vec![slot.clone()],
            ended_by: VTableEnd::SectionEnd,
            writes: Vec::new(),
            section: ".rdata".into(),
            tier: Tier::Proven,
            proof: Vec::new(),
        })
        .collect();
    let hierarchy = ClassHierarchy::build(&classes, vec![Vec::new(); classes.len()]);
    TypeInfo {
        image_base: BASE,
        is_64_bit: true,
        classes,
        vtables,
        type_descriptors: Vec::new(),
        vtts: Vec::new(),
        hierarchy,
        abi_seen: Vec::new(),
        sections_scanned: Vec::new(),
        rttiless,
        diagnostics: crate::diagnostics::Diagnostics::new(),
    }
}

/// `globals::find` over `image` with `types`, the tables of `initializers`.
fn globals_found(
    image: &PeImage,
    types: &TypeInfo,
    initializers: &[u32],
    limits: Limits,
) -> globals::Found {
    let parsed = ParsedImage::new(image);
    let functions = FunctionMap::of(image, None);
    let tables = initializer_tables(initializers);
    globals::find(
        &globals::Inputs {
            parsed: &parsed,
            functions: &functions,
            types: Some(types),
            caller_types: true,
            tables: &tables,
            imports: None,
            words: &[],
            relocated: &[],
            certificates: true,
        },
        limits,
        &Checkpoint::never(),
    )
    .expect("no probe")
}

/// The claims, as `(start, end, class or array, proof rules)`.
fn global_claims(found: &globals::Found) -> Vec<(u32, u32, String, Vec<&'static str>)> {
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
                c.proofs.iter().map(ProofStep::rule_id).collect(),
            )
        })
        .collect()
}

fn global_codes(found: &globals::Found, code: &str) -> Vec<String> {
    found
        .diagnostics
        .iter()
        .filter(|d| d.code == code)
        .map(|d| d.message.clone())
        .collect()
}

/// The initializer at 0x1000 stores the head at `constructed` into G and
/// registers the destructor at 0x1100, which stores the head at `destroyed`
/// back into G.
fn construct_and_destroy(constructed: u32, destroyed: u32) -> PeImage {
    globals_image(vec![
        F::at(0x1000)
            .lea(0, constructed)
            .store_rax(G)
            .lea(1, 0x1100)
            .jmp(WRAP),
        F::at(0x1100).lea(0, destroyed).store_rax(G).ret(),
        F::at(WRAP).ret(),
    ])
}

/// The initializer at 0x1000 stores the head at `head` into G, and returns.
fn construct_only(head: u32) -> PeImage {
    globals_image(vec![
        F::at(0x1000).lea(0, head).store_rax(G).ret(),
        F::at(WRAP).ret(),
    ])
}

// ===========================================================================
// globals.rs: the heads type recovery gives (`heads_of`)
// ===========================================================================

/// Two vtables at one head naming one class (one key) keep the class.
#[test]
fn a_head_listed_twice_with_one_class_keeps_its_class() {
    let types = types(
        &[("Base", &[]), ("Derived", &[0])],
        &[(VT_A, 1), (VT_A, 1)],
        &[],
    );
    let found = globals_found(&construct_only(VT_A), &types, &[0x1000], Limits::default());
    assert_eq!(
        global_claims(&found),
        vec![(G, G + 8, "Derived".to_string(), vec!["init.final-store"])],
        "two RTTI vtables at one head agreeing on the class keep it"
    );
}

/// A head found without RTTI and bound to exactly one class names it: the
/// global is refused for the offset such a head does not state, not for a
/// missing class.
#[test]
fn an_rttiless_head_bound_to_one_class_names_it() {
    let types = types(&[], &[], &[(VT_A, &["Widget"])]);
    let found = globals_found(&construct_only(VT_A), &types, &[0x1000], Limits::default());
    assert!(found.claims.is_empty(), "{:?}", global_claims(&found));
    let open = global_codes(&found, INITIALIZER_CLASS_OPEN);
    assert_eq!(open.len(), 1, "{:?}", found.diagnostics);
    assert!(
        open[0]
            .ends_with("the vtable 0x140020100 stored at 0x140030000 states no subobject offset"),
        "an RTTI-less vtable bound to one class names it, and only its offset is missing: {}",
        open[0]
    );
}

// ===========================================================================
// globals.rs: the hierarchy walk (`Search::derives`)
// ===========================================================================

/// A destructor that stores the base's head into a global constructed as
/// the derived class destroys it: the walk climbs from Derived to Base.
#[test]
fn a_destructor_storing_the_base_class_head_destroys_the_derived_global() {
    let types = types(
        &[("Base", &[]), ("Derived", &[0])],
        &[(VT_A, 0), (VT_B, 1)],
        &[],
    );
    let found = globals_found(
        &construct_and_destroy(VT_B, VT_A),
        &types,
        &[0x1000],
        Limits::default(),
    );
    assert_eq!(
        global_claims(&found),
        vec![(
            G,
            G + 8,
            "Derived".to_string(),
            vec!["init.final-store", "init.atexit-destructor"]
        )],
        "Base is a base of Derived, found by the walk: {:?}",
        found.diagnostics
    );
}

/// A destructor that stores the head of a class unrelated to the global's
/// contests it: the walk from the global's class never meets it.
#[test]
fn a_destructor_storing_an_unrelated_class_head_contests_the_global() {
    let types = types(
        &[("Base", &[]), ("Derived", &[0]), ("Other", &[])],
        &[(VT_B, 1), (VT_C, 2)],
        &[],
    );
    let found = globals_found(
        &construct_and_destroy(VT_B, VT_C),
        &types,
        &[0x1000],
        Limits::default(),
    );
    assert!(found.claims.is_empty(), "{:?}", global_claims(&found));
    assert_eq!(
        global_codes(&found, INITIALIZER_CLASS_CONTESTED).len(),
        1,
        "Other is neither Derived nor a base of it: {:?}",
        found.diagnostics
    );
}

/// A cycle in a corrupt hierarchy ends the walk at the first revisit: an
/// unrelated class is answered `false` at once, a contest, not the work
/// budget spent.
#[test]
fn a_cyclic_hierarchy_is_walked_once_and_answers_unrelated() {
    let types = types(
        &[("A", &[1]), ("B", &[0]), ("C", &[])],
        &[(VT_A, 0), (VT_C, 2)],
        &[],
    );
    let limits = Limits {
        work: 10_000,
        ..Limits::default()
    };
    let found = globals_found(
        &construct_and_destroy(VT_A, VT_C),
        &types,
        &[0x1000],
        limits,
    );
    assert!(found.claims.is_empty(), "{:?}", global_claims(&found));
    assert_eq!(
        global_codes(&found, INITIALIZER_CLASS_CONTESTED).len(),
        1,
        "C is no base of A even through the cycle A -> B -> A: {:?}",
        found.diagnostics
    );
    assert!(
        global_codes(&found, DATA_MAP_CEILING).is_empty(),
        "the cycle is walked once, far under the work budget: {:?}",
        found.diagnostics
    );
    assert!(found.work < 100, "{} work units", found.work);
}

/// The walk stops expanding only once it has visited more ids than there
/// are classes: a base id outside the classes counts, and the walk still
/// expands the class that brings the count to exactly the number of
/// classes.
#[test]
fn the_walk_expands_the_class_that_brings_the_visits_to_the_class_count() {
    // Derived (2) -> Mid (1), and a base id 9 that names no class; Mid ->
    // Base (0). The walk visits 2, then 9, then 1: three ids, three
    // classes, and Mid's base is still read.
    let types = types(
        &[("Base", &[]), ("Mid", &[0]), ("Derived", &[1, 9])],
        &[(VT_A, 0), (VT_B, 2)],
        &[],
    );
    let found = globals_found(
        &construct_and_destroy(VT_B, VT_A),
        &types,
        &[0x1000],
        Limits::default(),
    );
    assert_eq!(
        global_claims(&found),
        vec![(
            G,
            G + 8,
            "Derived".to_string(),
            vec!["init.final-store", "init.atexit-destructor"]
        )],
        "Base is reached through Mid after the stray id 9: {:?}",
        found.diagnostics
    );
}

// ===========================================================================
// globals.rs: the work budget's edge (`Search::charge`)
// ===========================================================================

/// A search whose work is exactly the budget is done whole: the last unit
/// fits.
#[test]
fn a_search_needing_exactly_the_work_budget_is_whole() {
    let types = types(
        &[("Base", &[]), ("Derived", &[0])],
        &[(VT_A, 0), (VT_B, 1)],
        &[],
    );
    let image = construct_and_destroy(VT_B, VT_A);
    let free = globals_found(&image, &types, &[0x1000], Limits::default());
    assert_eq!(global_claims(&free).len(), 1, "{:?}", free.diagnostics);
    assert!(free.work > 0);
    let limits = Limits {
        work: free.work,
        ..Limits::default()
    };
    let exact = globals_found(&image, &types, &[0x1000], limits);
    assert_eq!(
        global_claims(&exact),
        global_claims(&free),
        "a budget of exactly the {} units the search spends is enough: {:?}",
        free.work,
        exact.diagnostics
    );
    assert!(
        global_codes(&exact, DATA_MAP_CEILING).is_empty(),
        "no ceiling is reached at exactly the budget: {:?}",
        exact.diagnostics
    );
    assert_eq!(exact.work, free.work);
}

// ===========================================================================
// globals.rs: S1's arrays (`Search::s1`)
// ===========================================================================

/// Two final stores of one class 0x10 apart are an array of two by 0x10.
#[test]
fn two_stores_of_one_class_a_stride_apart_are_an_array() {
    let types = types(&[("Base", &[])], &[(VT_A, 0)], &[]);
    let image = globals_image(vec![
        F::at(0x1000)
            .lea(0, VT_A)
            .store_rax(G)
            .store_rax(G + 0x10)
            .ret(),
        F::at(WRAP).ret(),
    ]);
    let found = globals_found(&image, &types, &[0x1000], Limits::default());
    assert_eq!(
        global_claims(&found),
        vec![(
            G,
            G + 0x20,
            "Base[2] by 0x10".to_string(),
            vec!["init.final-store", "init.final-store"]
        )],
        "the stride is the distance between the two starts: {:?}",
        found.diagnostics
    );
}

// ===========================================================================
// globals.rs: the argument reader (`arg_calls`)
// ===========================================================================

/// A 16-bit `lea cx, [rip+f]` holds no address: the call it precedes
/// registers nothing.
#[test]
fn a_narrow_lea_hands_no_function_to_atexit() {
    let types = types(&[("Base", &[])], &[(VT_A, 0)], &[]);
    let wide = globals_image(vec![
        F::at(0x1000).lea(1, 0x1100).call(WRAP).ret(),
        F::at(0x1100).ret(),
        F::at(WRAP).ret(),
    ]);
    let found = globals_found(&wide, &types, &[0x1000], Limits::default());
    let registered: Vec<u32> = found.atexit.iter().map(|r| r.function).collect();
    assert_eq!(
        registered,
        vec![0x1100],
        "the control: `lea rcx` hands the function"
    );
    let narrow = globals_image(vec![
        F::at(0x1000).lea_cx(0x1100).call(WRAP).ret(),
        F::at(0x1100).ret(),
        F::at(WRAP).ret(),
    ]);
    let found = globals_found(&narrow, &types, &[0x1000], Limits::default());
    let registered: Vec<u32> = found.atexit.iter().map(|r| r.function).collect();
    assert_eq!(
        registered,
        Vec::<u32>::new(),
        "`lea cx` writes 16 bits of the address, which is no function"
    );
}
