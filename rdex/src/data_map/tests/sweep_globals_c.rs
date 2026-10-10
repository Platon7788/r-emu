//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/globals.rs` asked for (part c). The record is
//! `rdex/tests/mutants.recorded`.
//!
//! Part c is the end of the file: the last bound `settle` checks, the
//! relocated vptr words no initializer accounts for, and the straight-line
//! argument reader. The reader is private, so every test here reads it
//! through what it decides: whether a call of the certified `atexit`
//! wrapper registers a function (its first argument a vouched address),
//! and otherwise the `PE0251` that quotes the argument it saw.

#[allow(unused_imports)]
use super::*;
use crate::data_map::arbiter::Word;
use crate::data_map::globals::{Found, Inputs, Limits, find_with_heads};
use crate::diagnostics::INITIALIZER_CLASS_OPEN;
use crate::function_map::FunctionMap;
use crate::pe_imports::{ImportName, PeImport};

// ===========================================================================
// The images
// ===========================================================================

/// The bases [`test_image::build_file`] gives PE32+ and PE32 images.
const B64: u64 = 0x1_4000_0000;
const B32: u64 = 0x1000_0000;

/// `.text` RVAs: the initializer, a `ret` it registers, and the certified
/// `atexit` wrapper (a `ret`).
const INIT: u32 = 0x1000;
const E: u32 = 0x1800;
const WRAP: u32 = 0x1900;

/// `.rdata` RVAs: three vtable heads (`A`, `B`, and `A`'s secondary one at
/// subobject offset 0x10), an import slot, the unwind info, `.pdata`.
const VT_A: u32 = 0x2100;
const VT_B: u32 = 0x2120;
const VT_A16: u32 = 0x2140;
const SLOT: u32 = 0x2380;
const UNWIND: u32 = 0x2300;
const PDATA: u32 = 0x2800;

/// `.data` (writable) spans 0x3000..0x4000, the image's end unless a
/// read-only `.tail` follows at 0x4000.
const DATA_SECTION: u32 = 0xC000_0040;
const G: u32 = 0x3000;
const G2: u32 = 0x3100;
const DATA_END: u32 = 0x4000;

/// Code at an RVA, one instruction at a time.
struct Code {
    start: u32,
    bytes: Vec<u8>,
}

impl Code {
    fn at(start: u32) -> Self {
        Code {
            start,
            bytes: Vec::new(),
        }
    }

    fn here(&self) -> u32 {
        self.start + self.bytes.len() as u32
    }

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    /// `opcode`, then a 32-bit displacement from the next instruction to
    /// `target` (an RVA): RIP-relative operands and `rel32` branches.
    fn rel(&mut self, opcode: &[u8], target: u32) -> &mut Self {
        let next = self.here() + opcode.len() as u32 + 4;
        let displacement = (i64::from(target) - i64::from(next)) as i32;
        self.raw(opcode).raw(&displacement.to_le_bytes())
    }

    /// `opcode`, then a 32-bit absolute value (x86).
    fn abs(&mut self, opcode: &[u8], value: u64) -> &mut Self {
        self.raw(opcode).raw(&(value as u32).to_le_bytes())
    }

    fn call(&mut self, target: u32) -> &mut Self {
        self.rel(&[0xE8], target)
    }

    fn ret(&mut self) -> &mut Self {
        self.raw(&[0xC3])
    }

    /// x64 `lea rcx, [rip + target]`.
    fn lea_rcx(&mut self, target: u32) -> &mut Self {
        self.rel(&[0x48, 0x8D, 0x0D], target)
    }

    /// x64 `lea rax, [rip + target]`.
    fn lea_rax(&mut self, target: u32) -> &mut Self {
        self.rel(&[0x48, 0x8D, 0x05], target)
    }
}

/// The image: `.text` holding `pieces` (and a `ret` at [`E`] and at
/// [`WRAP`]), `.rdata` with the heads' words, `.data`, a read-only `.tail`
/// after `.data` when `tail`, a relocation block when `relocatable`. A
/// PE32+ image's `.pdata` names each piece as a function.
fn image(wide: bool, pieces: &[&Code], relocatable: bool, tail: bool) -> PeImage {
    let mut ret_e = Code::at(E);
    ret_e.ret();
    let mut ret_wrap = Code::at(WRAP);
    ret_wrap.ret();
    let mut all: Vec<&Code> = pieces.to_vec();
    all.push(&ret_e);
    all.push(&ret_wrap);
    let mut text = vec![0xCCu8; 0x1000];
    for piece in &all {
        put(&mut text, (piece.start - 0x1000) as usize, &piece.bytes);
    }
    let mut rdata = vec![0u8; 0x1000];
    let code_word = if wide { B64 } else { B32 } + 0x1000;
    for head in [VT_A, VT_B, VT_A16] {
        let at = (head - 0x2000) as usize;
        if wide {
            put(&mut rdata, at, &code_word.to_le_bytes());
        } else {
            put(&mut rdata, at, &(code_word as u32).to_le_bytes());
        }
    }
    let mut directories = Vec::new();
    if relocatable {
        // One block of two padding entries: what makes the image
        // relocatable.
        put(&mut rdata, 0x280, &0x1000u32.to_le_bytes());
        put(&mut rdata, 0x284, &12u32.to_le_bytes());
        directories.push((5, 0x2280, 12));
    }
    if wide {
        put(&mut rdata, (UNWIND - 0x2000) as usize, &[1, 0, 0, 0]);
        let mut functions: Vec<(u32, u32, u32)> = all
            .iter()
            .map(|p| (p.start, p.start + (p.bytes.len() as u32).max(1), UNWIND))
            .collect();
        functions.sort_unstable();
        let pdata = test_image::pdata(&functions);
        let size = pdata.len() as u32;
        put(&mut rdata, (PDATA - 0x2000) as usize, &pdata);
        directories.push((3, PDATA, size));
    }
    let mut sections = vec![
        (".text", 0x1000, CODE, text),
        (".rdata", 0x2000, RDATA, rdata),
        (".data", 0x3000, DATA_SECTION, vec![0u8; 0x1000]),
    ];
    if tail {
        sections.push((".tail", DATA_END, RDATA, vec![0u8; 0x1000]));
    }
    test_image::build(wide, &sections, &directories, INIT)
}

/// The heads of [`VT_A`], [`VT_B`] and [`VT_A16`] in `image`.
fn heads(image: &PeImage) -> Vec<(u64, &'static str, i64)> {
    let base = image.base();
    vec![
        (base + u64::from(VT_A), "A", 0),
        (base + u64::from(VT_B), "B", 0),
        (base + u64::from(VT_A16), "A", 0x10),
    ]
}

/// The `__xc` table holding `initializers`, and `wrapper`
/// as the certified `atexit` wrapper.
fn tables(initializers: &[u32], wrapper: u32) -> CrtTables {
    CrtTables {
        found: vec![CrtTable {
            kind: CrtTableKind::CxxInit,
            start: 0x2200,
            end: 0x2208 + 8 * initializers.len() as u32,
            entries: initializers
                .iter()
                .enumerate()
                .map(|(i, &target)| CrtEntry {
                    slot: 0x2208 + 8 * i as u32,
                    target: Some(target),
                    constructs: Vec::new(),
                    registers: Vec::new(),
                })
                .collect(),
            tier: Tier::Proven,
            proofs: Vec::new(),
        }],
        not_found: Vec::new(),
        not_searched: Vec::new(),
        wrappers: vec![CrtWrapper {
            function: wrapper,
            role: CrtWrapperRole::Atexit,
            tier: Tier::Inferred,
            proofs: Vec::new(),
        }],
    }
}

/// What the search over `image` reads besides the image.
struct Run<'a> {
    initializers: &'a [u32],
    wrapper: u32,
    words: &'a [Word],
    relocated: &'a [u32],
    imports: Option<&'a [PeImport]>,
    heads: Vec<(u64, &'static str, i64)>,
}

impl Run<'_> {
    fn of(image: &PeImage) -> Run<'static> {
        Run {
            initializers: &[INIT],
            wrapper: WRAP,
            words: &[],
            relocated: &[],
            imports: None,
            heads: heads(image),
        }
    }
}

fn search(image: &PeImage, run: &Run<'_>) -> Found {
    let parsed = ParsedImage::new(image);
    let functions = FunctionMap::of(image, None);
    let tables = tables(run.initializers, run.wrapper);
    find_with_heads(
        &Inputs {
            parsed: &parsed,
            functions: &functions,
            types: None,
            caller_types: false,
            tables: &tables,
            imports: run.imports,
            words: run.words,
            relocated: run.relocated,
            certificates: false,
        },
        Limits::default(),
        &run.heads,
        &Checkpoint::never(),
    )
    .expect("no probe")
}

/// The claims as `(start, end, class, tier, proofs' rules)`.
fn claims(found: &Found) -> Vec<(u32, u32, String, Tier, usize)> {
    found
        .claims
        .iter()
        .map(|c| {
            let class = match &c.kind {
                ItemKind::Global {
                    ty: GlobalType::Class { class, .. },
                } => class.name.clone(),
                other => format!("{other:?}"),
            };
            (c.start, c.end, class, c.tier.clone(), c.proofs.len())
        })
        .collect()
}

/// The first argument the argument reader handed the `atexit` wrapper:
/// `registered <rva>` when it was a vouched address and the function is
/// registered, else the value the `PE0251` quotes.
fn arg0(found: &Found) -> String {
    if let [registration] = found.atexit.as_slice() {
        return format!("registered {:#x}", registration.function);
    }
    assert!(
        found.atexit.is_empty(),
        "at most one registration: {:?}",
        found.atexit
    );
    for refusal in &found.diagnostics {
        if refusal.code != INITIALIZER_CLASS_OPEN {
            continue;
        }
        let message = &refusal.message;
        if let Some(end) = message.find(" as its argument")
            && let Some(start) = message[..end].rfind(" with ")
        {
            return message[start + " with ".len()..end].to_string();
        }
    }
    panic!(
        "no registration and no PE0251 quoting the argument: {:?}",
        found.diagnostics
    );
}

/// x64: an initializer that stores `A`'s head into [`G`] (a global for a
/// refusal to concern), then whatever the test lays.
fn init64() -> Code {
    let mut code = Code::at(INIT);
    code.lea_rax(VT_A).rel(&[0x48, 0x89, 0x05], G);
    code
}

/// x64: `code`, then `call WRAP; ret`, searched.
fn x64(mut code: Code) -> Found {
    code.call(WRAP).ret();
    let image = image(true, &[&code], false, false);
    search(&image, &Run::of(&image))
}

fn va32(rva: u32) -> u64 {
    B32 + u64::from(rva)
}

/// x86: an initializer that stores `A`'s head into [`G`]
/// (`mov dword [G], A`), then whatever the test lays.
fn init32() -> Code {
    let mut code = Code::at(INIT);
    code.abs(&[0xC7, 0x05], va32(G))
        .raw(&(va32(VT_A) as u32).to_le_bytes());
    code
}

/// x86: `code`, then `call WRAP; ret`, searched with the relocated sites
/// `relocated` and a relocation directory when `relocatable`.
fn x86(mut code: Code, relocatable: bool, relocated: &[u32]) -> Found {
    code.call(WRAP).ret();
    let image = image(false, &[&code], relocatable, false);
    assert_eq!(image.is_relocatable(), relocatable);
    let mut run = Run::of(&image);
    run.relocated = relocated;
    search(&image, &run)
}

/// What registering [`E`] looks like.
fn registered_e() -> String {
    format!("registered {E:#x}")
}

// ===========================================================================
// settle: an extent may end exactly at the image's end
// ===========================================================================

/// `settle` refuses a global past `SizeOfImage`; one whose end is exactly
/// `SizeOfImage` (its last byte the image's last) lies inside it.
#[test]
fn a_global_ending_exactly_at_the_end_of_the_image_is_claimed() {
    let last = DATA_END - 8;
    let mut code = Code::at(INIT);
    code.lea_rax(VT_A).rel(&[0x48, 0x89, 0x05], last).ret();
    let image = image(true, &[&code], false, false);
    assert_eq!(image.size_of_image(), u64::from(DATA_END));
    let found = search(&image, &Run::of(&image));
    assert_eq!(
        claims(&found),
        vec![(last, DATA_END, "A".to_string(), Tier::Inferred, 1)],
        "the global's end is SizeOfImage, inside the image: {:?}",
        found.diagnostics
    );
}

// ===========================================================================
// vptr_word_candidates
// ===========================================================================

fn word(start: u32, head: u32) -> Word {
    Word {
        start,
        width: 8,
        target: PointerTarget::Data(head),
    }
}

/// Words searched with no initializer, over an image with `.tail`.
fn candidates(words: &[Word], heads: Vec<(u64, &'static str, i64)>) -> Found {
    let image = image(true, &[], false, true);
    let mut run = Run::of(&image);
    run.initializers = &[];
    run.words = words;
    run.heads = heads;
    search(&image, &run)
}

/// A relocated vptr word is a candidate only in a section that is writable
/// and not executable, by its own bounds: not in `.rdata` below `.data`,
/// not at `.data`'s end (the first byte of the read-only `.tail`), and yes
/// at `.data`'s last word.
#[test]
fn a_vptr_word_is_a_candidate_only_inside_a_writable_data_section() {
    let image = image(true, &[], false, true);
    let words = [
        word(0x2200, VT_A),
        word(G2, VT_A),
        word(DATA_END - 8, VT_B),
        word(DATA_END, VT_B),
    ];
    let found = candidates(&words, heads(&image));
    assert_eq!(
        claims(&found),
        vec![
            (G2, G2 + 8, "A".to_string(), Tier::Candidate, 1),
            (DATA_END - 8, DATA_END, "B".to_string(), Tier::Candidate, 1),
        ],
        "the words in .rdata (0x2200) and in .tail (0x4000) name no object"
    );
}

/// A word just past a claimed global (at its end) is not that global's: it
/// is a candidate of its own.
#[test]
fn a_vptr_word_at_the_end_of_a_claimed_global_is_not_held_by_it() {
    let mut code = Code::at(INIT);
    code.lea_rax(VT_A).rel(&[0x48, 0x89, 0x05], G).ret();
    let image = image(true, &[&code], false, false);
    let words = [word(G + 8, VT_B)];
    let mut run = Run::of(&image);
    run.words = &words;
    let found = search(&image, &run);
    assert_eq!(
        claims(&found),
        vec![
            (G, G + 8, "A".to_string(), Tier::Inferred, 1),
            (G + 8, G + 16, "B".to_string(), Tier::Candidate, 1),
        ],
        "the claim G..G+8 does not hold the word at G+8"
    );
}

/// A word outside every claim whose object starts inside a claimed global
/// is that global's: no candidate.
#[test]
fn a_vptr_word_whose_object_starts_inside_a_claimed_global_is_no_candidate() {
    let mut code = Code::at(INIT);
    code.lea_rax(VT_A).rel(&[0x48, 0x89, 0x05], G).ret();
    let image = image(true, &[&code], false, false);
    // `A`'s secondary vptr at G + 0x10: its object starts at G, held.
    let words = [word(G + 0x10, VT_A16)];
    let mut run = Run::of(&image);
    run.words = &words;
    let found = search(&image, &run);
    assert_eq!(
        claims(&found),
        vec![(G, G + 8, "A".to_string(), Tier::Inferred, 1)],
        "the word at G+0x10 starts its object at G, which the claim holds"
    );
}

/// Two words of one class at one start are one candidate with both words'
/// proofs; two classes at one start are no candidate.
#[test]
fn vptr_words_at_one_start_agree_or_name_no_object() {
    let image = image(true, &[], false, true);
    let same = [word(G2, VT_A), word(G2 + 0x10, VT_A16)];
    let found = candidates(&same, heads(&image));
    assert_eq!(
        claims(&found),
        vec![(G2, G2 + 0x18, "A".to_string(), Tier::Candidate, 2)],
        "A's vptr and A's secondary vptr are one object of A, proved twice"
    );
    assert_eq!(
        found.claims[0].proofs,
        vec![
            ProofStep::Relocation {
                at: B64 + u64::from(G2)
            },
            ProofStep::Relocation {
                at: B64 + u64::from(G2 + 0x10)
            },
        ]
    );
    let rivals = [word(G2, VT_B), word(G2 + 0x10, VT_A16)];
    let found = candidates(&rivals, heads(&image));
    assert!(
        found.claims.is_empty(),
        "B and A at one start are no candidate: {:?}",
        claims(&found)
    );
}

/// The words kept as one candidate's proofs stop at
/// `MAX_DATA_PROOFS_PER_ITEM`; its extent still runs to the last word.
#[test]
fn a_candidates_relocation_proofs_stop_at_the_proof_ceiling() {
    let cap = crate::limits::MAX_DATA_PROOFS_PER_ITEM as u32;
    let count = cap + 1;
    // One class `C` with a head per word: word i at G2 + 8i, the head at
    // .rdata 0x2400 + 8i with subobject offset 8i.
    let names: Vec<(u64, &'static str, i64)> = (0..count)
        .map(|i| (B64 + u64::from(0x2400 + 8 * i), "C", i64::from(8 * i)))
        .collect();
    let words: Vec<Word> = (0..count)
        .map(|i| word(G2 + 8 * i, 0x2400 + 8 * i))
        .collect();
    let found = candidates(&words, names);
    assert_eq!(
        claims(&found),
        vec![(
            G2,
            G2 + 8 * count,
            "C".to_string(),
            Tier::Candidate,
            cap as usize
        )],
        "{count} words make one candidate with {cap} proofs, the ceiling"
    );
}

// ===========================================================================
// arg_calls: what it charges and where it stops
// ===========================================================================

/// The argument reader charges each instruction it decodes: a NOP more in
/// the initializer costs one step of the code scan and one of the reader.
#[test]
fn the_argument_reader_charges_every_instruction_it_decodes() {
    let steps = |nops: usize| {
        let mut code = init64();
        code.lea_rcx(E).raw(&vec![0x90; nops]);
        let found = x64(code);
        assert_eq!(arg0(&found), registered_e());
        found.steps
    };
    let (short, long) = (steps(0), steps(8));
    assert_eq!(
        long - short,
        16,
        "8 NOPs more: 8 steps of the scan and 8 of the argument reader ({short} -> {long})"
    );
}

/// A tail jump to a target inside the function's own window is a branch,
/// not a call: it is not read as one, and the reading stops there. A call
/// (not a jump) to the same place is one.
#[test]
fn a_tail_jump_inside_the_window_is_no_call_and_a_call_there_is_one() {
    for (opcode, expected) in [(0xE9u8, None), (0xE8, Some(E))] {
        let mut code = Code::at(INIT);
        code.lea_rcx(E);
        // The wrapper lies right after the branch, inside the window.
        let inner = code.here() + 5;
        code.rel(&[opcode], inner).ret();
        assert_eq!(inner + 1, code.here());
        let image = image(true, &[&code], false, false);
        let mut run = Run::of(&image);
        run.wrapper = inner;
        let found = search(&image, &run);
        let got: Vec<Option<u32>> = found.atexit.iter().map(|r| Some(r.function)).collect();
        assert_eq!(
            got,
            expected.into_iter().map(Some).collect::<Vec<_>>(),
            "opcode {opcode:#04x} to {inner:#x}, inside the window: {:?}",
            found.diagnostics
        );
    }
}

/// The reading stops at a `ret`: a call laid after it, inside the window,
/// is not read.
#[test]
fn the_argument_reader_stops_at_a_return() {
    let mut code = Code::at(INIT);
    code.ret().lea_rcx(E).call(WRAP).ret();
    let image = image(true, &[&code], false, false);
    let found = search(&image, &Run::of(&image));
    assert!(
        found.atexit.is_empty(),
        "the call after the ret is never reached: {:?}",
        found.atexit
    );
}

/// A call through a fixed memory slot (`call [rip + slot]`) is a call
/// through that slot: through the CRT's `_crt_atexit` import, it registers.
#[test]
fn a_call_through_an_atexit_import_slot_registers() {
    let mut code = Code::at(INIT);
    code.lea_rcx(E).rel(&[0xFF, 0x15], SLOT).ret();
    let image = image(true, &[&code], false, false);
    let imports = [PeImport {
        library: "ucrtbase.dll".to_string(),
        name: ImportName::Named("_crt_atexit".to_string()),
        iat_rva: SLOT,
    }];
    let mut run = Run::of(&image);
    run.imports = Some(&imports);
    let found = search(&image, &run);
    assert_eq!(arg0(&found), registered_e());
    assert!(
        found.atexit[0].proofs.iter().any(
            |p| matches!(p, ProofStep::InitAtexitCall { via, .. } if via.contains("_crt_atexit"))
        ),
        "{:?}",
        found.atexit[0].proofs
    );
}

// ===========================================================================
// arg_calls: x64 register values
// ===========================================================================

/// `mov rcx, rax` copies a constant; `mov cx, ax` leaves RCX unknown.
#[test]
fn a_register_copy_carries_a_constant_only_into_a_wide_register() {
    for (copy, expected) in [
        (&[0x48u8, 0x89, 0xC1][..], registered_e()),
        (&[0x66, 0x89, 0xC1][..], "None".to_string()),
    ] {
        let mut code = init64();
        code.lea_rax(E).raw(copy);
        assert_eq!(arg0(&x64(code)), expected, "after the copy {copy:02x?}");
    }
}

/// `xor ecx, ecx` makes RCX the constant 0; `xor ecx, eax` and the narrow
/// `xor cx, cx` leave it unknown.
#[test]
fn only_a_wide_register_xored_with_itself_is_zero() {
    for (xor, expected) in [
        (&[0x31u8, 0xC9][..], "Some(Imm(0))"),
        (&[0x31, 0xC1][..], "None"),
        (&[0x66, 0x31, 0xC9][..], "None"),
    ] {
        let mut code = init64();
        code.lea_rcx(E).raw(xor);
        assert_eq!(arg0(&x64(code)), expected, "after {xor:02x?}");
    }
}

// ===========================================================================
// arg_calls: x86 pushes, and what a relocation vouches for
// ===========================================================================

/// `push E` (an immediate): an address in an image without relocations; in
/// a relocatable one only where a relocation names the immediate.
#[test]
fn a_pushed_immediate_is_an_address_only_where_a_relocation_vouches() {
    let laid = || {
        let mut code = Code::at(INIT);
        let site = code.here() + 1;
        code.abs(&[0x68], va32(E));
        (code, site)
    };
    let (code, _) = laid();
    assert_eq!(
        arg0(&x86(code, false, &[])),
        registered_e(),
        "not relocatable"
    );
    let (code, _) = laid();
    assert!(
        x86(code, true, &[]).atexit.is_empty(),
        "relocatable, the immediate not relocated: a plain constant"
    );
    let (code, site) = laid();
    assert_eq!(
        arg0(&x86(code, true, &[site])),
        registered_e(),
        "relocatable, the immediate relocated at {site:#x}"
    );
}

/// `lea eax, [E]; push eax`: an address in an image without relocations
/// (no RIP on x86, so nothing but that vouches); in a relocatable one only
/// where a relocation names the displacement.
#[test]
fn a_pushed_lea_is_an_address_only_where_a_relocation_vouches() {
    let laid = || {
        let mut code = Code::at(INIT);
        let site = code.here() + 2;
        code.abs(&[0x8D, 0x05], va32(E)).raw(&[0x50]);
        (code, site)
    };
    let (code, _) = laid();
    assert_eq!(
        arg0(&x86(code, false, &[])),
        registered_e(),
        "not relocatable"
    );
    let (code, _) = laid();
    assert!(
        x86(code, true, &[]).atexit.is_empty(),
        "relocatable, the displacement not relocated: no address"
    );
    let (code, site) = laid();
    assert_eq!(
        arg0(&x86(code, true, &[site])),
        registered_e(),
        "relocatable, the displacement relocated at {site:#x}"
    );
}

/// A pushed register carries its constant: `mov eax, E; push eax`.
#[test]
fn a_pushed_register_carries_its_constant() {
    let mut code = Code::at(INIT);
    code.abs(&[0xB8], va32(E)).raw(&[0x50]);
    assert_eq!(arg0(&x86(code, false, &[])), registered_e());
}

/// `push 5` (an 8-bit immediate) pushes the constant 5.
#[test]
fn a_pushed_short_immediate_is_a_constant() {
    let mut code = init32();
    code.raw(&[0x6A, 0x05]);
    assert_eq!(arg0(&x86(code, false, &[])), "Some(Imm(5))");
}

/// The reader keeps at most 64 pushed words: the 65th push is not kept, so
/// the last argument read is the 64th.
#[test]
fn the_pushed_words_stop_at_64() {
    for (zeros, expected) in [(63, registered_e()), (64, "Some(Imm(0))".to_string())] {
        let mut code = init32();
        for _ in 0..zeros {
            code.raw(&[0x6A, 0x00]);
        }
        code.abs(&[0x68], va32(E));
        assert_eq!(
            arg0(&x86(code, false, &[])),
            expected,
            "{zeros} pushes of 0, then push E"
        );
    }
}

/// `pop` takes the last pushed word off, and forgets the register it pops
/// into.
#[test]
fn a_pop_takes_the_last_word_off_and_forgets_its_register() {
    // push E; push 0; pop ecx: E is the last pushed again.
    let mut code = init32();
    code.abs(&[0x68], va32(E)).raw(&[0x6A, 0x00, 0x59]);
    assert_eq!(arg0(&x86(code, false, &[])), registered_e());
    // mov eax, E; push 0; pop eax; push eax: EAX is unknown.
    let mut code = init32();
    code.abs(&[0xB8], va32(E)).raw(&[0x6A, 0x00, 0x58, 0x50]);
    assert_eq!(arg0(&x86(code, false, &[])), "None");
}

/// `sub esp, 4` keeps what was pushed; `and esp, -16` (any other write of
/// ESP) forgets it.
#[test]
fn only_add_or_sub_of_esp_keeps_the_pushed_words() {
    for (adjust, expected) in [
        (&[0x83u8, 0xEC, 0x04][..], registered_e()),
        (&[0x83, 0xE4, 0xF0][..], "None".to_string()),
    ] {
        let mut code = init32();
        code.abs(&[0x68], va32(E)).raw(adjust);
        assert_eq!(
            arg0(&x86(code, false, &[])),
            expected,
            "push E, then {adjust:02x?}"
        );
    }
}
