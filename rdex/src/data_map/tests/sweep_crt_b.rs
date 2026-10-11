//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/crt.rs` asked for (its later lines). The record is
//! `rdex/tests/mutants.recorded`.

#[allow(unused_imports)]
use super::*;
use crate::data_map::crt::{self, Found, Inputs, ShapeBudget};
use crate::diagnostics::CRT_WRAPPER_UNCERTIFIED;
use crate::limits::{
    MAX_CRT_CERTIFICATES, MAX_CRT_CONSUMER_CALLS, MAX_CRT_SHAPE_WORDS_PER_IMAGE,
    MAX_CRT_TABLE_SLOTS,
};

// ===========================================================================
// The images
// ===========================================================================

/// A PE32 image's base ([`test_image::build_file`]'s).
const BASE32: u64 = 0x1000_0000;

/// `.rdata` RVAs: the import address table's first slot, and a table
/// `[XC_A, XC_Z]` of one slot between null brackets.
const IAT: u32 = 0x2000;
const XC_A: u32 = 0x2100;
const XC_SLOT: u32 = 0x2108;
const XC_Z: u32 = 0x2110;
/// A second null-bracketed run of one slot, for an onexit table.
const OTHER: u32 = 0x2120;
/// A `ret` in `.text`, the function an initializer hands on.
const E: u32 = 0x1040;

/// Code at an RVA, built one instruction at a time.
struct Asm {
    start: u32,
    bytes: Vec<u8>,
}

impl Asm {
    fn at(start: u32) -> Self {
        Asm {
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

    fn lea_rcx(&mut self, target: u32) -> &mut Self {
        self.rel(&[0x48, 0x8D, 0x0D], target)
    }

    fn lea_rdx(&mut self, target: u32) -> &mut Self {
        self.rel(&[0x48, 0x8D, 0x15], target)
    }

    fn lea_rax(&mut self, target: u32) -> &mut Self {
        self.rel(&[0x48, 0x8D, 0x05], target)
    }

    /// `call [rip + slot]`.
    fn call_slot(&mut self, slot: u32) -> &mut Self {
        self.rel(&[0xFF, 0x15], slot)
    }

    fn call(&mut self, target: u32) -> &mut Self {
        self.rel(&[0xE8], target)
    }

    fn jmp(&mut self, target: u32) -> &mut Self {
        self.rel(&[0xE9], target)
    }

    fn ret(&mut self) -> &mut Self {
        self.raw(&[0xC3])
    }
}

/// `.text` at 0x1000: `ret`s, with each piece at its RVA.
fn text(pieces: &[&Asm]) -> Vec<u8> {
    let mut code = vec![0xC3u8; 0x800];
    for piece in pieces {
        put(&mut code, (piece.start - 0x1000) as usize, &piece.bytes);
    }
    code
}

/// The import directory of `ucrtbase.dll!names` laid at the start of
/// `.rdata`: slot `i` at `IAT + width * i`, the lookup table at 0x2040, the
/// descriptor at 0x2080, the DLL's name at 0x20B0, the hint/names from
/// 0x2300. Its two directory entries.
fn imports(rdata: &mut Vec<u8>, wide: bool, names: &[&str]) -> Vec<(usize, u32, u32)> {
    let width = if wide { 8 } else { 4 };
    for (i, name) in names.iter().enumerate() {
        let hint = 0x300 + 0x20 * i;
        let rva = 0x2000 + hint as u32;
        for thunks in [0x00usize, 0x40] {
            let at = thunks + width * i;
            if wide {
                put(rdata, at, &u64::from(rva).to_le_bytes());
            } else {
                put(rdata, at, &rva.to_le_bytes());
            }
        }
        let mut entry = vec![0u8, 0];
        entry.extend_from_slice(name.as_bytes());
        entry.push(0);
        put(rdata, hint, &entry);
    }
    let mut descriptor = [0u8; 20];
    descriptor[0..4].copy_from_slice(&0x2040u32.to_le_bytes());
    descriptor[12..16].copy_from_slice(&0x20B0u32.to_le_bytes());
    descriptor[16..20].copy_from_slice(&IAT.to_le_bytes());
    put(rdata, 0x80, &descriptor);
    put(rdata, 0xB0, b"ucrtbase.dll\0");
    vec![
        (1, 0x2080, 40),
        (12, IAT, (width * (names.len() + 1)) as u32),
    ]
}

/// A base relocation block at `.rdata` 0x280 (two padding entries): what
/// makes the image relocatable. Its directory entry.
fn relocations(rdata: &mut Vec<u8>) -> (usize, u32, u32) {
    put(rdata, 0x280, &0x1000u32.to_le_bytes());
    put(rdata, 0x284, &12u32.to_le_bytes());
    put(rdata, 0x288, &[0; 4]);
    (5, 0x2280, 12)
}

/// The image: `.text` from `pieces`, `.rdata` importing `names`, holding
/// `words` (`(rva, value)` pointer-sized) and, when `relocatable`, a
/// relocation block. The entry point is 0x1000.
fn image(
    wide: bool,
    pieces: &[&Asm],
    names: &[&str],
    words: &[(u32, u64)],
    relocatable: bool,
) -> PeImage {
    let mut rdata = Vec::new();
    let mut directories = imports(&mut rdata, wide, names);
    if relocatable {
        directories.push(relocations(&mut rdata));
    }
    for &(rva, value) in words {
        let at = (rva - 0x2000) as usize;
        if wide {
            put(&mut rdata, at, &value.to_le_bytes());
        } else {
            put(&mut rdata, at, &(value as u32).to_le_bytes());
        }
    }
    rdata.resize(0x400, 0);
    test_image::build(
        wide,
        &[
            (".text", 0x1000, CODE, text(pieces)),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &directories,
        0x1000,
    )
}

/// The CRT search over `image`, its own imports, the `groups` (a POGO
/// record when there are any), the relocated sites `relocated`.
fn search(
    image: &PeImage,
    certificates: bool,
    groups: &[(u32, u32, String)],
    relocated: &[u32],
) -> Found {
    let parsed = ParsedImage::new(image);
    let (imports, _) = parsed.imports_with_notes().expect("the imports");
    let functions = FunctionMap::of(image, None);
    let inputs = Inputs {
        image,
        functions: &functions,
        imports: Some(imports),
        groups,
        pogo: !groups.is_empty(),
        tables: &[],
        width: if image.is_64_bit() { 8 } else { 4 },
        relocated,
        certificates,
        named: &[],
    };
    crt::find(&inputs, &Checkpoint::never()).expect("no probe")
}

/// The `.CRT$XC?` groups of `[XC_A, XC_Z]`.
fn xc_groups() -> Vec<(u32, u32, String)> {
    vec![
        (XC_A, 8, ".CRT$XCA".to_string()),
        (XC_SLOT, 8, ".CRT$XCU".to_string()),
        (XC_Z, 8, ".CRT$XCZ".to_string()),
    ]
}

/// What the search says of the consumer calls: the reason `__xi`, which no
/// call here names, is not found for.
fn consumer_note(found: &Found) -> String {
    let search = found
        .tables
        .not_found
        .iter()
        .find(|s| s.kind == CrtTableKind::CInit)
        .expect("__xi is searched for and not found");
    search.reasons[1].clone()
}

/// The messages of the findings with `code`.
fn messages(found: &Found, code: &str) -> Vec<String> {
    found
        .diagnostics
        .iter()
        .filter(|r| r.code == code)
        .map(|r| r.message.clone())
        .collect()
}

/// The ceilings the search names in its partial reasons.
fn ceilings(found: &Found) -> Vec<(&'static str, u64, u64)> {
    found
        .partial
        .iter()
        .filter_map(|r| match r {
            PartialReason::Ceiling {
                limit,
                cap,
                reached,
            } => Some((*limit, *cap, *reached)),
            _ => None,
        })
        .collect()
}

fn wrappers(found: &Found) -> Vec<(u32, CrtWrapperRole)> {
    found
        .tables
        .wrappers
        .iter()
        .map(|w| (w.function, w.role))
        .collect()
}

/// The note of one consumer call with constant arguments, and of one
/// without.
const ONE_CONSTANT: &str = "1 call(s) reach `_initterm` or `_initterm_e`, 1 with constant arguments in the image, 0 without";
const ONE_UNREADABLE: &str = "1 call(s) reach `_initterm` or `_initterm_e`, 0 with constant arguments in the image, 1 without";

// ===========================================================================
// The `_register_onexit_function` calls (task K3g)
// ===========================================================================

/// An x64 image importing `_register_onexit_function` (slot [`IAT`]) whose
/// code at 0x1000 makes `n` calls `lea rcx, [OTHER]; call [rip + IAT]`.
fn onexit_calls(n: usize) -> Found {
    let mut code = Asm::at(0x1000);
    for _ in 0..n {
        code.lea_rcx(OTHER).call_slot(IAT);
    }
    code.ret();
    let image = image(true, &[&code], &["_register_onexit_function"], &[], false);
    search(&image, false, &[], &[])
}

#[test]
fn an_onexit_call_through_a_jmp_stub_and_one_through_the_slot_are_both_read() {
    // `lea rcx, [XC_A]; call STUB` (STUB: `jmp [rip + IAT]`), then
    // `lea rcx, [OTHER]; call [rip + IAT]`.
    const STUB: u32 = 0x1400;
    let mut code = Asm::at(0x1000);
    code.lea_rcx(XC_A).call(STUB);
    let second = code.here();
    code.lea_rcx(OTHER).call_slot(IAT).ret();
    let mut stub = Asm::at(STUB);
    stub.rel(&[0xFF, 0x25], IAT);
    let image = image(
        true,
        &[&code, &stub],
        &["_register_onexit_function"],
        &[],
        false,
    );
    let found = search(&image, false, &[], &[]);
    let read: Vec<(u64, u32, u32)> = found
        .onexit
        .iter()
        .map(|c| (c.site, c.table, c.slot))
        .collect();
    assert_eq!(
        read,
        vec![
            (BASE + 0x1007, XC_A, IAT),
            (BASE + u64::from(second) + 7, OTHER, IAT),
        ],
        "the call through the `jmp [slot]` stub and the call through the slot each locate their onexit table"
    );
}

#[test]
fn the_onexit_calls_past_their_ceiling_are_counted_and_the_first_ones_kept() {
    let calls = MAX_CRT_CONSUMER_CALLS + 1;
    let found = onexit_calls(calls);
    assert_eq!(
        found.onexit.len(),
        MAX_CRT_CONSUMER_CALLS,
        "the first MAX_CRT_CONSUMER_CALLS onexit calls are kept, no more"
    );
    let ceiling = messages(&found, DATA_MAP_CEILING);
    assert_eq!(
        ceiling,
        vec![format!(
            "the data map reads at most {MAX_CRT_CONSUMER_CALLS} calls of `_register_onexit_function` (MAX_CRT_CONSUMER_CALLS) and met {calls}: the tables past it are not located"
        )],
        "one ceiling finding, counting every onexit call met"
    );
    assert_eq!(
        ceilings(&found),
        vec![(
            "MAX_CRT_CONSUMER_CALLS",
            MAX_CRT_CONSUMER_CALLS as u64,
            calls as u64
        )]
    );
}

#[test]
fn exactly_the_ceiling_of_onexit_calls_is_read_whole_and_reaches_no_ceiling() {
    let found = onexit_calls(MAX_CRT_CONSUMER_CALLS);
    assert_eq!(
        found.onexit.len(),
        MAX_CRT_CONSUMER_CALLS,
        "every call kept"
    );
    assert!(
        messages(&found, DATA_MAP_CEILING).is_empty() && ceilings(&found).is_empty(),
        "MAX_CRT_CONSUMER_CALLS onexit calls are within the ceiling: {:?}",
        messages(&found, DATA_MAP_CEILING)
    );
}

// ===========================================================================
// The consumer calls and their count
// ===========================================================================

/// An x64 image importing `_initterm` (slot [`IAT`]) with the table
/// `[XC_A, XC_Z]` holding [`E`], whose code is `code` at 0x1000.
fn initterm64(code: &Asm) -> Found {
    let image = image(
        true,
        &[code],
        &["_initterm"],
        &[(XC_SLOT, BASE + u64::from(E))],
        false,
    );
    search(&image, false, &[], &[])
}

#[test]
fn the_note_counts_the_consumer_calls_with_constant_arguments_and_without() {
    let mut code = Asm::at(0x1000);
    code.lea_rcx(XC_A)
        .lea_rdx(XC_Z)
        .call_slot(IAT)
        .call_slot(IAT)
        .ret();
    let note = consumer_note(&initterm64(&code));
    assert!(
        note.contains(
            "2 call(s) reach `_initterm` or `_initterm_e`, 1 with constant arguments in the image, 1 without"
        ),
        "two calls, the second with its arguments forgotten by the first: {note}"
    );
}

#[test]
fn exactly_the_ceiling_of_consumer_calls_reaches_no_ceiling() {
    let mut code = Asm::at(0x1000);
    for _ in 0..MAX_CRT_CONSUMER_CALLS {
        code.lea_rcx(XC_A).lea_rdx(XC_Z).call_slot(IAT);
    }
    code.ret();
    let found = initterm64(&code);
    assert!(
        consumer_note(&found).contains(&format!(
            "{MAX_CRT_CONSUMER_CALLS} call(s) reach `_initterm` or `_initterm_e`, {MAX_CRT_CONSUMER_CALLS} with constant arguments"
        )),
        "{}",
        consumer_note(&found)
    );
    assert!(
        messages(&found, DATA_MAP_CEILING).is_empty() && ceilings(&found).is_empty(),
        "MAX_CRT_CONSUMER_CALLS consumer calls are within the ceiling: {:?}",
        messages(&found, DATA_MAP_CEILING)
    );
}

#[test]
fn a_return_between_the_arguments_and_the_call_forgets_them() {
    let mut code = Asm::at(0x1000);
    code.lea_rcx(XC_A).lea_rdx(XC_Z).ret().call_slot(IAT).ret();
    let note = consumer_note(&initterm64(&code));
    assert!(
        note.contains(ONE_UNREADABLE),
        "a `ret` ends the straight line the arguments were read on: {note}"
    );
}

// ===========================================================================
// The argument reader, x64
// ===========================================================================

#[test]
fn popping_an_argument_register_forgets_it_and_popping_another_does_not() {
    for (pop, expected) in [(0x59u8, ONE_UNREADABLE), (0x58, ONE_CONSTANT)] {
        let mut code = Asm::at(0x1000);
        code.lea_rcx(XC_A)
            .lea_rdx(XC_Z)
            .raw(&[pop])
            .call_slot(IAT)
            .ret();
        let note = consumer_note(&initterm64(&code));
        assert!(
            note.contains(expected),
            "after `pop` {pop:#x} the note is {expected:?}: {note}"
        );
    }
}

#[test]
fn a_lea_into_a_16_bit_register_states_no_argument() {
    let mut code = Asm::at(0x1000);
    code.lea_rdx(XC_Z)
        .rel(&[0x66, 0x8D, 0x0D], XC_A) // lea cx, [rip + XC_A]
        .call_slot(IAT)
        .ret();
    let note = consumer_note(&initterm64(&code));
    assert!(
        note.contains(ONE_UNREADABLE),
        "`lea cx` leaves RCX unknown: {note}"
    );
}

#[test]
fn a_64_bit_immediate_states_an_argument_on_an_image_without_relocations() {
    let mut code = Asm::at(0x1000);
    code.raw(&[0x48, 0xB9]) // mov rcx, imm64
        .raw(&(BASE + u64::from(XC_A)).to_le_bytes())
        .raw(&[0x48, 0xBA]) // mov rdx, imm64
        .raw(&(BASE + u64::from(XC_Z)).to_le_bytes())
        .call_slot(IAT)
        .ret();
    let note = consumer_note(&initterm64(&code));
    assert!(
        note.contains(ONE_CONSTANT),
        "`mov rcx, imm64` and `mov rdx, imm64` state the bounds: {note}"
    );
}

#[test]
fn a_register_copy_carries_a_constant_only_into_a_wide_register() {
    // `mov rcx, rax` copies the constant; `mov cx, ax` leaves RCX unknown.
    for (copy, expected) in [
        (&[0x48u8, 0x89, 0xC1][..], ONE_CONSTANT),
        (&[0x66, 0x89, 0xC1][..], ONE_UNREADABLE),
    ] {
        let mut code = Asm::at(0x1000);
        code.lea_rdx(XC_Z)
            .lea_rax(XC_A)
            .raw(copy)
            .call_slot(IAT)
            .ret();
        let note = consumer_note(&initterm64(&code));
        assert!(
            note.contains(expected),
            "after the copy {copy:02x?} the note is {expected:?}: {note}"
        );
    }
}

// ===========================================================================
// The argument reader, x86: pushes, and what a relocation vouches for
// ===========================================================================

/// A PE32 image importing `_initterm` (slot [`IAT`]) with the table
/// `[XC_A, XC_Z]` holding [`E`], whose code is `code` at 0x1000; with a
/// relocation directory when `relocatable`, and `relocated` the sites the
/// search is told are relocated.
fn initterm32(code: &Asm, relocatable: bool, relocated: &[u32]) -> String {
    let image = image(
        false,
        &[code],
        &["_initterm"],
        &[(XC_SLOT, BASE32 + u64::from(E))],
        relocatable,
    );
    assert_eq!(image.is_relocatable(), relocatable);
    consumer_note(&search(&image, false, &[], relocated))
}

fn va32(rva: u32) -> u64 {
    BASE32 + u64::from(rva)
}

/// `call [IAT]`, x86.
fn call_iat32(code: &mut Asm) -> &mut Asm {
    code.abs(&[0xFF, 0x15], va32(IAT))
}

/// `lea eax, [Z]; push eax; lea eax, [A]; push eax; call [IAT]`, and the
/// RVAs of the two displacements.
fn lea_push32() -> (Asm, Vec<u32>) {
    let mut code = Asm::at(0x1000);
    let mut sites = Vec::new();
    for bound in [XC_Z, XC_A] {
        sites.push(code.here() + 2);
        code.abs(&[0x8D, 0x05], va32(bound)).raw(&[0x50]);
    }
    call_iat32(&mut code).ret();
    (code, sites)
}

/// `push Z; push A; call [IAT]` (immediates), and the immediates' RVAs.
fn push_imm32() -> (Asm, Vec<u32>) {
    let mut code = Asm::at(0x1000);
    let mut sites = Vec::new();
    for bound in [XC_Z, XC_A] {
        sites.push(code.here() + 1);
        code.abs(&[0x68], va32(bound));
    }
    call_iat32(&mut code).ret();
    (code, sites)
}

/// `mov eax, Z; push eax; mov eax, A; push eax; call [IAT]`, and the
/// immediates' RVAs.
fn mov_push32() -> (Asm, Vec<u32>) {
    let mut code = Asm::at(0x1000);
    let mut sites = Vec::new();
    for bound in [XC_Z, XC_A] {
        sites.push(code.here() + 1);
        code.abs(&[0xB8], va32(bound)).raw(&[0x50]);
    }
    call_iat32(&mut code).ret();
    (code, sites)
}

#[test]
fn on_an_x86_image_without_relocations_a_lea_and_a_pushed_register_state_the_arguments() {
    let (code, _) = lea_push32();
    let note = initterm32(&code, false, &[]);
    assert!(
        note.contains(ONE_CONSTANT),
        "no relocation is needed to vouch for an absolute `lea` on an image that cannot move, and `push eax` pushes its constant: {note}"
    );
}

#[test]
fn a_pop_takes_the_last_pushed_word_off_the_arguments() {
    // `push Z; push A; push ecx; pop ecx; call [IAT]`.
    let mut code = Asm::at(0x1000);
    code.abs(&[0x68], va32(XC_Z))
        .abs(&[0x68], va32(XC_A))
        .raw(&[0x51, 0x59]);
    call_iat32(&mut code).ret();
    let note = initterm32(&code, false, &[]);
    assert!(
        note.contains(ONE_CONSTANT),
        "the pushed-and-popped ECX is gone and the bounds are the top two words: {note}"
    );
}

#[test]
fn on_a_relocatable_x86_image_only_a_relocated_operand_is_an_argument() {
    for (what, (code, sites)) in [
        ("push imm32", push_imm32()),
        ("lea eax, [disp32]", lea_push32()),
        ("mov eax, imm32", mov_push32()),
    ] {
        let note = initterm32(&code, true, &[]);
        assert!(
            note.contains(ONE_UNREADABLE),
            "`{what}` with no relocation at its operand vouches for no address: {note}"
        );
        let note = initterm32(&code, true, &sites);
        assert!(
            note.contains(ONE_CONSTANT),
            "`{what}` with its operand relocated at {sites:#x?} states the bounds: {note}"
        );
    }
}

// ===========================================================================
// The table-shape check
// ===========================================================================

/// An x64 image whose `.rdata` at 0x2000 is `len` zero bytes.
fn zeros(len: usize) -> PeImage {
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x10]),
            (".rdata", 0x2000, RDATA, vec![0; len]),
        ],
        &[],
        0x1000,
    )
}

#[test]
fn a_run_one_slot_past_the_slot_ceiling_is_not_table_shaped() {
    let image = zeros((MAX_CRT_TABLE_SLOTS as usize + 2) * 8);
    let a = 0x2000;
    let checkpoint = Checkpoint::never();
    let mut budget = ShapeBudget::new(&checkpoint);
    assert!(
        crt::table_shaped(&image, a, a + MAX_CRT_TABLE_SLOTS * 8, 8, &mut budget)
            .expect("no probe"),
        "MAX_CRT_TABLE_SLOTS words apart, null throughout: table-shaped"
    );
    let mut budget = ShapeBudget::new(&checkpoint);
    assert!(
        !crt::table_shaped(&image, a, a + (MAX_CRT_TABLE_SLOTS + 1) * 8, 8, &mut budget)
            .expect("no probe"),
        "MAX_CRT_TABLE_SLOTS + 1 words apart: past the ceiling, not table-shaped"
    );
}

#[test]
fn checks_that_fill_the_word_budget_exactly_all_pass_and_the_next_does_not() {
    // Each check of a run 65535 words apart reads its two brackets and the
    // 65534 words between them: 65536 words, sixteen of which are the
    // budget exactly.
    let image = zeros((MAX_CRT_TABLE_SLOTS as usize + 2) * 8);
    let (a, z) = (0x2000, 0x2000 + (MAX_CRT_TABLE_SLOTS - 1) * 8);
    let per_check = 2 + u64::from(MAX_CRT_TABLE_SLOTS - 2);
    let fits = MAX_CRT_SHAPE_WORDS_PER_IMAGE / per_check;
    assert_eq!(fits * per_check, MAX_CRT_SHAPE_WORDS_PER_IMAGE);
    let checkpoint = Checkpoint::never();
    let mut budget = ShapeBudget::new(&checkpoint);
    for i in 0..fits {
        assert!(
            crt::table_shaped(&image, a, z, 8, &mut budget).expect("no probe"),
            "check {i} of {fits}, each reading {per_check} words, fits the budget of {MAX_CRT_SHAPE_WORDS_PER_IMAGE}"
        );
    }
    assert!(
        !crt::table_shaped(&image, a, z, 8, &mut budget).expect("no probe"),
        "the budget is spent"
    );
}

#[test]
fn a_run_whose_first_bracket_is_not_null_is_not_table_shaped() {
    let mut rdata = vec![0u8; 0x200];
    put(&mut rdata, 0x100, &1u64.to_le_bytes());
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x10]),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[],
        0x1000,
    );
    let checkpoint = Checkpoint::never();
    let mut budget = ShapeBudget::new(&checkpoint);
    assert!(
        !crt::table_shaped(&image, 0x2100, 0x2110, 8, &mut budget).expect("no probe"),
        "the word at 0x2100 is 1, not a null bracket"
    );
    assert!(
        crt::table_shaped(&image, 0x2120, 0x2130, 8, &mut budget).expect("no probe"),
        "0x2120..0x2130, null throughout, is table-shaped"
    );
}

// ===========================================================================
// The local calls and the `_initterm` certificate
// ===========================================================================

/// An x64 image importing nothing the search reads but `_cexit`, whose
/// code at 0x1000 makes one call `lea rcx, [XC_A]; lea rdx, [XC_Z]; call
/// target(i)` per `i` in `0..n`, the table `[XC_A, XC_Z]` holding 0x17F0;
/// `extra` laid over the `ret`s. Searched with the certificates on.
fn local_calls(n: u32, target: impl Fn(u32) -> u32, extra: &[&Asm]) -> Found {
    let mut code = Asm::at(0x1000);
    for i in 0..n {
        code.lea_rcx(XC_A).lea_rdx(XC_Z).call(target(i));
    }
    code.ret();
    assert!(code.here() < 0x1600, "the calls end before their targets");
    let mut pieces = vec![&code];
    pieces.extend_from_slice(extra);
    let image = image(
        true,
        &pieces,
        &["_cexit"],
        &[(XC_SLOT, BASE + 0x17F0)],
        false,
    );
    search(&image, true, &[], &[])
}

#[test]
fn the_local_calls_past_their_ceiling_are_counted_and_the_first_ones_kept() {
    let n = MAX_CRT_CONSUMER_CALLS as u32 + 1;
    let found = local_calls(n, |_| 0x1600, &[]);
    let note = consumer_note(&found);
    assert!(
        note.contains(&format!(
            "; {MAX_CRT_CONSUMER_CALLS} call(s) of a local function with a table's constant bounds, 0 of them"
        )),
        "the first MAX_CRT_CONSUMER_CALLS local calls are kept, no more: {note}"
    );
    let ceiling = messages(&found, DATA_MAP_CEILING);
    assert_eq!(
        ceiling,
        vec![format!(
            "the data map reads at most {MAX_CRT_CONSUMER_CALLS} calls of a local function with a table's constant bounds (MAX_CRT_CONSUMER_CALLS) and met {n}: the ones past it are not certified"
        )]
    );
}

#[test]
fn exactly_the_ceiling_of_local_calls_reaches_no_ceiling() {
    let found = local_calls(MAX_CRT_CONSUMER_CALLS as u32, |_| 0x1600, &[]);
    let note = consumer_note(&found);
    assert!(
        note.contains(&format!(
            "; {MAX_CRT_CONSUMER_CALLS} call(s) of a local function"
        )),
        "{note}"
    );
    assert!(
        messages(&found, DATA_MAP_CEILING).is_empty() && ceilings(&found).is_empty(),
        "MAX_CRT_CONSUMER_CALLS local calls are within the ceiling: {:?}",
        messages(&found, DATA_MAP_CEILING)
    );
}

#[test]
fn the_certificate_ceiling_counts_every_candidate_it_left_unrun() {
    // One more distinct local function (each a `ret`) than may be run.
    let n = MAX_CRT_CERTIFICATES as u32 + 1;
    let found = local_calls(n, |i| 0x1600 + 0x10 * i, &[]);
    let refused = messages(&found, CRT_WRAPPER_UNCERTIFIED);
    assert_eq!(
        refused.len(),
        MAX_CRT_CERTIFICATES,
        "each function run and not certified is reported: {refused:#?}"
    );
    assert!(
        refused
            .iter()
            .all(|m| m.contains("a candidate for `_initterm` or `_initterm_e` (called at")),
        "the finding names what the function was a candidate for: {refused:#?}"
    );
    let ceiling = messages(&found, DATA_MAP_CEILING);
    assert_eq!(
        ceiling,
        vec![format!(
            "the data map certifies at most {MAX_CRT_CERTIFICATES} functions by emulation (MAX_CRT_CERTIFICATES) and met {n} candidates: the ones past it are not run"
        )]
    );
    assert_eq!(
        ceilings(&found),
        vec![(
            "MAX_CRT_CERTIFICATES",
            MAX_CRT_CERTIFICATES as u64,
            u64::from(n)
        )]
    );
}

#[test]
fn a_local_call_through_a_jmp_thunk_is_certified_at_the_thunks_target() {
    // 0x1600: `jmp 0x1680`; 0x1680 is a `ret`.
    let mut thunk = Asm::at(0x1600);
    thunk.jmp(0x1680);
    let found = local_calls(1, |_| 0x1600, &[&thunk]);
    let refused = messages(&found, CRT_WRAPPER_UNCERTIFIED);
    assert_eq!(refused.len(), 1, "{refused:#?}");
    assert!(
        refused[0].starts_with("the function at 0x140001680, a candidate for"),
        "the thunk's target is the function run: {}",
        refused[0]
    );
}

#[test]
fn a_local_call_of_a_function_that_starts_with_a_call_is_no_thunk() {
    // 0x1600: `call 0x1680; ret`; 0x1680 is a `ret`.
    let mut function = Asm::at(0x1600);
    function.call(0x1680).ret();
    let found = local_calls(1, |_| 0x1600, &[&function]);
    let refused = messages(&found, CRT_WRAPPER_UNCERTIFIED);
    assert_eq!(refused.len(), 1, "{refused:#?}");
    assert!(
        refused[0].starts_with("the function at 0x140001600, a candidate for"),
        "only a `jmp` makes a thunk: {}",
        refused[0]
    );
}

// ===========================================================================
// The `atexit` wrappers
// ===========================================================================

/// The initializer, held by the POGO-recorded `__xc` table.
const INIT: u32 = 0x1300;
const W1: u32 = 0x1340;
const W2: u32 = 0x1380;

/// `sub rsp, 28h; call [rip + IAT]; add rsp, 28h; ret` at `at`.
fn wrapper(at: u32) -> Asm {
    let mut code = Asm::at(at);
    code.raw(&[0x48, 0x83, 0xEC, 0x28])
        .call_slot(IAT)
        .raw(&[0x48, 0x83, 0xC4, 0x28])
        .ret();
    code
}

/// An x64 image importing `ucrtbase.dll!_crt_atexit` (slot [`IAT`]), the
/// `__xc` table holding [`INIT`] (`init`), and the wrappers at [`W1`] and
/// [`W2`]; searched with the certificates on and the `.CRT$XC?` groups.
fn atexit_search(init: &Asm, relocatable: bool) -> Found {
    let (w1, w2) = (wrapper(W1), wrapper(W2));
    let image = image(
        true,
        &[init, &w1, &w2],
        &["_crt_atexit"],
        &[(XC_SLOT, BASE + u64::from(INIT))],
        relocatable,
    );
    search(&image, true, &xc_groups(), &[])
}

#[test]
fn an_initializer_that_hands_a_function_to_two_wrappers_certifies_both() {
    // `lea rcx, [E]; call W1; lea rcx, [E]; jmp W2`.
    let mut init = Asm::at(INIT);
    init.lea_rcx(E).call(W1).lea_rcx(E).jmp(W2);
    let found = atexit_search(&init, false);
    assert_eq!(
        wrappers(&found),
        vec![(W1, CrtWrapperRole::Atexit), (W2, CrtWrapperRole::Atexit)],
        "the read goes on past a call and stops at the jump; each wrapper is its own: {:#?}",
        found.diagnostics
    );
}

#[test]
fn the_initializer_read_stops_at_its_return() {
    // `ret; lea rcx, [E]; jmp W1`.
    let mut init = Asm::at(INIT);
    init.ret().lea_rcx(E).jmp(W1);
    let found = atexit_search(&init, false);
    assert!(
        wrappers(&found).is_empty() && messages(&found, CRT_WRAPPER_UNCERTIFIED).is_empty(),
        "nothing past the `ret` is read: {:?}",
        wrappers(&found)
    );
}

#[test]
fn an_indirect_call_forgets_the_initializers_argument() {
    // `lea rcx, [E]; call rax; jmp W1`.
    let mut init = Asm::at(INIT);
    init.lea_rcx(E).raw(&[0xFF, 0xD0]).jmp(W1);
    let found = atexit_search(&init, false);
    assert!(
        wrappers(&found).is_empty() && messages(&found, CRT_WRAPPER_UNCERTIFIED).is_empty(),
        "RCX is unknown after `call rax`: {:?}",
        wrappers(&found)
    );
}

#[test]
fn an_x64_initializers_immediate_needs_no_relocation_on_a_relocatable_image() {
    // `mov rcx, imm64 E; jmp W1`, on an image with a relocation directory.
    let mut init = Asm::at(INIT);
    init.raw(&[0x48, 0xB9])
        .raw(&(BASE + u64::from(E)).to_le_bytes())
        .jmp(W1);
    let found = atexit_search(&init, true);
    assert_eq!(
        wrappers(&found),
        vec![(W1, CrtWrapperRole::Atexit)],
        "an x64 image's immediate is an address without a relocation: {:#?}",
        found.diagnostics
    );
}

/// `_initterm`: `[first, last)` forwards, every non-null slot called (the
/// certificate tests' walker).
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

#[test]
fn one_function_certified_in_two_roles_is_recorded_in_each() {
    // W walks `[rcx, rdx)` as `_initterm` when RDX is non-zero, and hands
    // RCX to `_crt_atexit` when it is zero. The code at 0x1000 calls it on
    // `__xc` (making it a local consumer), and `__xc`'s initializer hands
    // it a function (making it an `atexit` candidate).
    const W: u32 = 0x1400;
    let mut call = Asm::at(0x1000);
    call.lea_rcx(XC_A).lea_rdx(XC_Z).call(W).ret();
    let mut init = Asm::at(INIT);
    init.lea_rcx(E).jmp(W);
    let mut w = Asm::at(W);
    w.raw(&[0x48, 0x85, 0xD2]) // test rdx, rdx
        .raw(&[0x74, INITTERM.len() as u8]) // jz atexit
        .raw(INITTERM);
    let tail = wrapper(w.here());
    w.raw(&tail.bytes);
    let image = image(
        true,
        &[&call, &init, &w],
        &["_crt_atexit"],
        &[(XC_SLOT, BASE + u64::from(INIT))],
        false,
    );
    let found = search(&image, true, &[], &[]);
    assert_eq!(
        wrappers(&found),
        vec![(W, CrtWrapperRole::Initterm), (W, CrtWrapperRole::Atexit)],
        "one function, two roles, two records: {:#?}",
        found.diagnostics
    );
}
