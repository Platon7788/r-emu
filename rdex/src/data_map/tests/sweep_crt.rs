//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/crt.rs` asked for. The record is `rdex/tests/mutants.recorded`.
//!
//! Most tests call the CRT search (`crt::find`) or its table reader
//! (`crt::table`) directly on an x64 image laid by hand, with the inputs
//! (imports, POGO groups, pointer-table runs) stated in the test, so what
//! is asserted is the search's own answer.

#[allow(unused_imports)]
use super::*;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::{Decoder, DecoderOptions, Instruction};

use crate::cancel::{CancelProbe, Cancelled};
use crate::data_map::crt::{self, Found, FunctionEvidence, Inputs, OnexitCall};
use crate::diagnostics::{
    CRT_ENTRY_NOT_FUNCTION, CRT_TABLE_BOUNDS_DISAGREE, DATA_MAP_CEILING, DATA_MAP_SOURCE_REFUSED,
    TLS_CALLBACKS_DISAGREE,
};
use crate::function_map::FunctionMap;
use crate::limits::{MAX_CODE_SCAN_BYTES_PER_IMAGE, MAX_CRT_TABLE_SLOTS};
use crate::pe_imports::{ImportName, PeImport};
use crate::pointer_tables::{PtrTable, TableEnd, TableShape};

/// The `_initterm` import's slot (`.rdata`).
const IAT: u32 = 0x2000;
/// The `_register_onexit_function` import's slot.
const ONEXIT_IAT: u32 = 0x2008;
/// A function's first byte in `.text`: a `ret`.
const ENTRY: u32 = 0x1040;
/// Where the calls start, and the entry point.
const CALLS: u32 = 0x1100;
/// A table's brackets: `__x?_a`, and `__x?_z` one slot later.
const A: u32 = 0x2100;
const Z: u32 = 0x2110;
/// A second table sharing `A`, one slot longer.
const Z2: u32 = 0x2120;

fn rel(target: u32, next: u32) -> [u8; 4] {
    ((i64::from(target) - i64::from(next)) as i32).to_le_bytes()
}

/// `lea rcx, [rip+target]` at `at` (7 bytes).
fn lea_rcx(code: &mut Vec<u8>, at: u32, target: u32) {
    let mut bytes = vec![0x48, 0x8D, 0x0D];
    bytes.extend_from_slice(&rel(target, at + 7));
    put(code, (at - 0x1000) as usize, &bytes);
}

/// `lea rdx, [rip+target]` at `at` (7 bytes).
fn lea_rdx(code: &mut Vec<u8>, at: u32, target: u32) {
    let mut bytes = vec![0x48, 0x8D, 0x15];
    bytes.extend_from_slice(&rel(target, at + 7));
    put(code, (at - 0x1000) as usize, &bytes);
}

/// `call [rip+slot]` at `at` (6 bytes).
fn call_slot(code: &mut Vec<u8>, at: u32, slot: u32) {
    let mut bytes = vec![0xFF, 0x15];
    bytes.extend_from_slice(&rel(slot, at + 6));
    put(code, (at - 0x1000) as usize, &bytes);
}

/// `call target` at `at` (5 bytes).
fn call_near(code: &mut Vec<u8>, at: u32, target: u32) {
    let mut bytes = vec![0xE8];
    bytes.extend_from_slice(&rel(target, at + 5));
    put(code, (at - 0x1000) as usize, &bytes);
}

/// One consumer call at `at`: `lea rcx, [first]; lea rdx, [last]; call
/// [IAT]`, 20 bytes.
fn consumer(code: &mut Vec<u8>, at: u32, first: u32, last: u32) {
    lea_rcx(code, at, first);
    lea_rdx(code, at + 7, last);
    call_slot(code, at + 14, IAT);
}

/// `.text` of `ret`s.
fn rets() -> Vec<u8> {
    vec![0xC3; 0x200]
}

/// `.rdata` of zeros, with the function at [`ENTRY`] in the slot `A + 8`
/// and in the slot `Z + 8`.
fn rdata() -> Vec<u8> {
    let mut rdata = vec![0u8; 0x300];
    put(&mut rdata, 0x108, &(BASE + u64::from(ENTRY)).to_le_bytes());
    put(&mut rdata, 0x118, &(BASE + u64::from(ENTRY)).to_le_bytes());
    rdata
}

/// An x64 image: `.text` at 0x1000 holding `code`, `.rdata` at 0x2000.
fn image(code: Vec<u8>, rdata: Vec<u8>) -> PeImage {
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[],
        CALLS,
    )
}

/// A named import of `ucrtbase.dll` whose slot is at `iat`.
fn import(name: &str, iat: u32) -> PeImport {
    PeImport {
        library: "ucrtbase.dll".to_string(),
        name: ImportName::Named(name.to_string()),
        iat_rva: iat,
    }
}

fn initterm() -> Vec<PeImport> {
    vec![import("_initterm", IAT)]
}

/// A function-pointer run the pointer-table scan found at `rva`, its slots
/// the function at [`ENTRY`].
fn run(rva: u32, slots: usize) -> PtrTable {
    PtrTable {
        va: BASE + u64::from(rva),
        header_va: BASE + u64::from(rva),
        slots: vec![BASE + u64::from(ENTRY); slots],
        shape: TableShape::FnSlice {
            len: slots,
            origin: None,
        },
        ended_by: TableEnd::NonPointer {
            at: BASE + u64::from(rva) + 8 * slots as u64,
            value: 0,
        },
        section: ".rdata".to_string(),
        writable: false,
    }
}

/// What the search is handed, besides the image.
struct Given<'a> {
    imports: Option<&'a [PeImport]>,
    groups: &'a [(u32, u32, &'a str)],
    pogo: bool,
    tables: &'a [PtrTable],
    certificates: bool,
    /// What the code names; `None`: what the image's own code scan finds.
    named: Option<&'a [u32]>,
}

impl Given<'_> {
    fn nothing() -> Given<'static> {
        Given {
            imports: None,
            groups: &[],
            pogo: false,
            tables: &[],
            certificates: false,
            named: None,
        }
    }
}

/// `crt::find` over `image` with `functions` as the function map, under
/// `checkpoint`.
fn search_under(
    image: &PeImage,
    functions: &FunctionMap,
    given: &Given<'_>,
    checkpoint: &Checkpoint<'_>,
) -> Result<Found, Cancelled> {
    let groups: Vec<(u32, u32, String)> = given
        .groups
        .iter()
        .map(|(rva, size, name)| (*rva, *size, name.to_string()))
        .collect();
    let scanned = crate::data_map::references::scan(
        &ParsedImage::new(image),
        &crate::data_map::Ceilings::default(),
        checkpoint,
        &mut Diagnostics::new(),
        &mut Vec::new(),
    )?;
    let scanned = scanned.named().to_vec();
    let inputs = Inputs {
        image,
        functions,
        imports: given.imports,
        groups: &groups,
        pogo: given.pogo,
        tables: given.tables,
        width: if image.is_64_bit() { 8 } else { 4 },
        relocated: &[],
        certificates: given.certificates,
        named: given.named.unwrap_or(&scanned),
    };
    crt::find(&inputs, checkpoint)
}

/// `crt::find` over `image`, its own function map, no probe.
fn search(image: &PeImage, given: &Given<'_>) -> Found {
    let functions = FunctionMap::of(image, None);
    search_under(image, &functions, given, &Checkpoint::never()).expect("no probe")
}

/// Every table found, as `(kind, start, end, tier)`.
fn listed(found: &Found) -> Vec<(CrtTableKind, u32, u32, Tier)> {
    found
        .tables
        .found
        .iter()
        .map(|t| (t.kind, t.start, t.end, t.tier.clone()))
        .collect()
}

/// The messages of the findings with `code`.
fn coded(found: &Found, code: &str) -> Vec<String> {
    found
        .diagnostics
        .iter()
        .filter(|r| r.code == code)
        .map(|r| r.message.clone())
        .collect()
}

/// Every reason the search for `kind` gave, joined.
fn reasons(found: &Found, kind: CrtTableKind) -> String {
    found
        .tables
        .not_found
        .iter()
        .filter(|s| s.kind == kind)
        .flat_map(|s| s.reasons.iter().cloned())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// The image with one consumer call naming `(first, last)` at [`CALLS`],
/// searched with the `_initterm` import and nothing else.
fn one_call(first: u32, last: u32, code: Vec<u8>, rdata: Vec<u8>) -> Found {
    let mut code = code;
    consumer(&mut code, CALLS, first, last);
    let imports = initterm();
    search(
        &image(code, rdata),
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    )
}

// ===========================================================================
// The consumer search's refusals and its small predicates
// ===========================================================================

/// An import slot whose VA does not fit above the base is a `PE0244` and a
/// partial map, never a silent skip.
#[test]
fn an_import_slot_past_the_top_of_the_address_space_is_a_pe0244_and_a_partial_map() {
    const TOP: u64 = 0xFFFF_FFFF_FFF0_0000;
    let mut file = test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, rets()),
            (".rdata", 0x2000, RDATA, rdata()),
        ],
        &[],
        CALLS,
    );
    let at = test_image::OPTIONAL_HEADER + 24;
    file[at..at + 8].copy_from_slice(&TOP.to_le_bytes());
    let image = PeImage::load(&file).expect("base + SizeOfImage fits");
    let imports = vec![import("_initterm", 0xFFFF_0000)];
    let found = search(
        &image,
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    let refused = coded(&found, DATA_MAP_SOURCE_REFUSED);
    assert_eq!(
        refused.len(),
        1,
        "expected one PE0244 for the unaddressable slot: {refused:?}"
    );
    assert!(
        refused[0].contains("the `_initterm` import slot at RVA 0xffff0000"),
        "the finding names the slot: {refused:?}"
    );
    assert!(
        found.partial.iter().any(|p| matches!(
            p,
            PartialReason::SourceRefused {
                source: "CRT consumer search"
            }
        )),
        "the map is partial by the consumer search: {:?}",
        found.partial
    );
}

#[test]
fn only_the_crt_libraries_are_trusted_for_initterm() {
    for library in [
        "ucrtbase.dll",
        "MSVCR120.dll",
        "api-ms-win-crt-runtime-l1-1-0.dll",
    ] {
        assert!(crt::is_crt_library(library), "{library} is a CRT library");
    }
    for library in [
        "kernel32.dll",
        "ucrtbased.dll",
        "api-ms-win-crt-heap-l1-1-0.dll",
    ] {
        assert!(
            !crt::is_crt_library(library),
            "{library} is not a CRT library"
        );
    }
}

/// A base register makes an operand's address unknown, with or without an
/// index; only an operand with neither (or RIP-relative) is fixed.
#[test]
fn an_operand_with_a_base_register_has_no_fixed_address() {
    let decode = |bytes: &[u8]| -> Instruction {
        let mut decoder = Decoder::with_ip(64, bytes, BASE + 0x1000, DecoderOptions::NONE);
        decoder.decode()
    };
    // lea rcx, [rbx+10h]
    assert_eq!(
        crt::fixed_address(&decode(&[0x48, 0x8D, 0x4B, 0x10])),
        None,
        "a based operand is not fixed"
    );
    // lea rcx, [rsi*8+10h]
    assert_eq!(
        crt::fixed_address(&decode(&[0x48, 0x8D, 0x0C, 0xF5, 0x10, 0, 0, 0])),
        None,
        "an indexed operand is not fixed"
    );
    // lea rcx, [10002000h]
    assert_eq!(
        crt::fixed_address(&decode(&[0x48, 0x8D, 0x0C, 0x25, 0x00, 0x20, 0x00, 0x10])),
        Some(0x1000_2000),
        "an absolute operand is fixed"
    );
}

/// An instruction that writes registers it does not name (`cpuid` here)
/// clears the arguments read so far: the call after it has none.
#[test]
fn an_implicit_register_write_clears_the_arguments_before_the_call() {
    let mut code = rets();
    lea_rcx(&mut code, CALLS, A);
    lea_rdx(&mut code, CALLS + 7, Z);
    put(&mut code, (CALLS + 14 - 0x1000) as usize, &[0x0F, 0xA2]); // cpuid
    call_slot(&mut code, CALLS + 16, IAT);
    let imports = initterm();
    let found = search(
        &image(code, rdata()),
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert_eq!(
        listed(&found),
        vec![],
        "the call's arguments were cleared, so no table is named"
    );
    let why = reasons(&found, CrtTableKind::CxxInit);
    assert!(
        why.contains("1 call(s) reach `_initterm` or `_initterm_e`, 0 with constant arguments in the image, 1 without"),
        "the call is counted without arguments: {why}"
    );
}

/// With the import directory refused and certificates allowed, the search
/// still reads the code for local calls with a table's bounds.
#[test]
fn certificates_read_local_calls_even_when_the_import_directory_is_refused() {
    let mut code = rets();
    lea_rcx(&mut code, CALLS, A);
    lea_rdx(&mut code, CALLS + 7, Z);
    call_near(&mut code, CALLS + 14, ENTRY);
    let found = search(
        &image(code, rdata()),
        &Given {
            certificates: true,
            ..Given::nothing()
        },
    );
    let why = reasons(&found, CrtTableKind::CInit);
    assert!(
        why.contains("1 call(s) of a local function with a table's constant bounds"),
        "the local call was read: {why}"
    );
}

/// On a relocatable x64 image an immediate needs no relocation to be an
/// address: only an x86 image's immediates are vouched for by one.
#[test]
fn an_x64_immediate_argument_is_an_address_without_a_relocation() {
    let mut code = rets();
    let mut bytes = vec![0x48, 0xB9]; // mov rcx, imm64
    bytes.extend_from_slice(&(BASE + u64::from(A)).to_le_bytes());
    bytes.extend_from_slice(&[0x48, 0xBA]); // mov rdx, imm64
    bytes.extend_from_slice(&(BASE + u64::from(Z)).to_le_bytes());
    put(&mut code, (CALLS - 0x1000) as usize, &bytes);
    call_slot(&mut code, CALLS + 20, IAT);
    let mut rdata = rdata();
    // One base-relocation block, header only.
    put(&mut rdata, 0x280, &0x1000u32.to_le_bytes());
    put(&mut rdata, 0x284, &8u32.to_le_bytes());
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[(5, 0x2280, 8)],
        CALLS,
    );
    assert!(image.is_relocatable(), "the test image is relocatable");
    let imports = initterm();
    let found = search(
        &image,
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::CxxInit, A, Z, Tier::Inferred)],
        "the immediates are the table's bounds"
    );
}

/// A direct call reaches the import through a stub only when the stub is a
/// `jmp [slot]`: a function that merely loads the slot is no stub.
#[test]
fn a_function_that_loads_the_import_slot_is_not_a_jmp_stub() {
    let mut code = rets();
    lea_rcx(&mut code, CALLS, A);
    lea_rdx(&mut code, CALLS + 7, Z);
    call_near(&mut code, CALLS + 14, 0x1180);
    let mut load = vec![0x48, 0x8B, 0x05]; // mov rax, [rip+IAT]
    load.extend_from_slice(&rel(IAT, 0x1187));
    put(&mut code, 0x180, &load);
    let imports = initterm();
    let found = search(
        &image(code, rdata()),
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert_eq!(listed(&found), vec![], "no consumer call");
    let why = reasons(&found, CrtTableKind::CxxInit);
    assert!(
        why.contains("0 call(s) reach `_initterm`"),
        "the load is not a call of the import: {why}"
    );
}

/// A stub is a `jmp` *and* a memory operand: a function whose first
/// instruction names the slot as its memory destination without jumping
/// through it (`mov [slot], rax`) is no stub either.
#[test]
fn a_function_that_stores_to_the_import_slot_is_not_a_jmp_stub() {
    let mut code = rets();
    lea_rcx(&mut code, CALLS, A);
    lea_rdx(&mut code, CALLS + 7, Z);
    call_near(&mut code, CALLS + 14, 0x1180);
    let mut store = vec![0x48, 0x89, 0x05]; // mov [rip+IAT], rax
    store.extend_from_slice(&rel(IAT, 0x1187));
    put(&mut code, 0x180, &store);
    let imports = initterm();
    let found = search(
        &image(code, rdata()),
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert_eq!(listed(&found), vec![], "no consumer call");
    let why = reasons(&found, CrtTableKind::CxxInit);
    assert!(
        why.contains("0 call(s) reach `_initterm`"),
        "the store is not a jump through the import: {why}"
    );
}

/// The code of a second executable section right after the first (its
/// first byte the first one's end) is searched, in that section.
#[test]
fn a_consumer_call_in_a_second_adjoining_code_section_is_found() {
    let mut text2 = rets();
    let at = 0x2000u32;
    let mut bytes = vec![0x48, 0x8D, 0x0D];
    bytes.extend_from_slice(&rel(0x3100, at + 7));
    bytes.extend_from_slice(&[0x48, 0x8D, 0x15]);
    bytes.extend_from_slice(&rel(0x3110, at + 14));
    bytes.extend_from_slice(&[0xFF, 0x15]);
    bytes.extend_from_slice(&rel(0x3000, at + 20));
    put(&mut text2, 0, &bytes);
    let mut rdata = vec![0u8; 0x300];
    put(&mut rdata, 0x108, &(BASE + u64::from(ENTRY)).to_le_bytes());
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x1000]),
            (".text2", 0x2000, CODE, text2),
            (".rdata", 0x3000, RDATA, rdata),
        ],
        &[],
        0x2000,
    );
    assert_eq!(image.sections()[0].end_rva(), 0x2000, "the sections adjoin");
    let imports = vec![import("_initterm", 0x3000)];
    let found = search(
        &image,
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::CxxInit, 0x3100, 0x3110, Tier::Inferred)],
        "the call in `.text2` names the table"
    );
}

/// The decode budget charges each run its own length: code at a high RVA
/// is short, and is searched.
#[test]
fn short_code_at_a_high_rva_is_within_the_decode_budget() {
    const HIGH: u32 = 0x0800_0000;
    let mut text = vec![0xC3u8; 0x200];
    let mut bytes = vec![0x48, 0x8D, 0x0D];
    bytes.extend_from_slice(&rel(0x1100, HIGH + 7));
    bytes.extend_from_slice(&[0x48, 0x8D, 0x15]);
    bytes.extend_from_slice(&rel(0x1110, HIGH + 14));
    bytes.extend_from_slice(&[0xFF, 0x15]);
    bytes.extend_from_slice(&rel(0x1000, HIGH + 20));
    put(&mut text, 0, &bytes);
    let mut rdata = vec![0u8; 0x200];
    put(
        &mut rdata,
        0x108,
        &(BASE + u64::from(HIGH) + 0x40).to_le_bytes(),
    );
    let image = test_image::build(
        true,
        &[
            (".rdata", 0x1000, RDATA, rdata),
            (".text", HIGH, CODE, text),
        ],
        &[],
        HIGH,
    );
    let imports = vec![import("_initterm", 0x1000)];
    let found = search(
        &image,
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert!(
        coded(&found, DATA_MAP_CEILING).is_empty(),
        "0x200 bytes of code are within MAX_CODE_SCAN_BYTES_PER_IMAGE: {:?}",
        coded(&found, DATA_MAP_CEILING)
    );
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::CxxInit, 0x1100, 0x1110, Tier::Inferred)],
        "the call at the high RVA names the table"
    );
}

/// A code section longer than the decode budget is refused whole by the
/// ceiling, before a byte of it is decoded (a probe that cancels after a
/// few asks catches a search that decodes it instead).
#[test]
fn code_past_the_decode_budget_is_a_ceiling_and_is_not_decoded() {
    let mapped = u32::try_from(MAX_CODE_SCAN_BYTES_PER_IMAGE).expect("fits") + 0x1000;
    let mut file = test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, vec![0u8; 0x200]),
            (".rdata", 0x1000 + mapped, RDATA, vec![0u8; 0x200]),
        ],
        &[],
        0x1000,
    );
    let virtual_size = test_image::SECTION_TABLE + 8;
    file[virtual_size..virtual_size + 4].copy_from_slice(&mapped.to_le_bytes());
    let image = PeImage::load(&file).expect("the image loads");
    assert_eq!(image.sections()[0].end_rva(), 0x1000 + mapped);
    // The function map of a small image: its starts are inside `.text`.
    let functions = FunctionMap::of(&image_small(), None);
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let probe: CancelProbe = Arc::new(move || counter.fetch_add(1, Ordering::Relaxed) >= 64);
    let checkpoint = Checkpoint::new(Some(&probe));
    let imports = vec![import("_initterm", 0x800)];
    let found = search_under(
        &image,
        &functions,
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
        &checkpoint,
    )
    .expect("the search refuses the long run without decoding it, so the probe is asked a few times only");
    assert!(
        found.partial.iter().any(|p| matches!(
            p,
            PartialReason::Ceiling {
                limit: "MAX_CODE_SCAN_BYTES_PER_IMAGE",
                ..
            }
        )),
        "the decode budget is reached: {:?}",
        found.partial
    );
}

fn image_small() -> PeImage {
    image(rets(), rdata())
}

/// Task K3h's per-KiB probe in the consumer decode asks once per KiB it
/// crosses, so a few KiB of code ask it a bounded number of times.
#[test]
fn the_consumer_decode_asks_the_probe_a_bounded_number_of_times() {
    let mut code = vec![0x90u8; 0xC00];
    code.push(0xC3);
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata()),
        ],
        &[],
        0x1000,
    );
    let functions = FunctionMap::of(&image, None);
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let probe: CancelProbe = Arc::new(move || counter.fetch_add(1, Ordering::Relaxed) >= 100);
    let checkpoint = Checkpoint::new(Some(&probe));
    let imports = initterm();
    let result = search_under(
        &image,
        &functions,
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
        &checkpoint,
    );
    assert!(
        result.is_ok(),
        "3 KiB of code ask the probe far fewer than 100 times; it was asked {} times",
        asked.load(Ordering::Relaxed)
    );
}

/// A call or tail jump of `_register_onexit_function` is read; any other
/// instruction naming its slot is not.
#[test]
fn only_a_call_of_register_onexit_locates_an_onexit_table() {
    let mut code = rets();
    lea_rcx(&mut code, CALLS, 0x2100);
    call_slot(&mut code, CALLS + 7, ONEXIT_IAT);
    lea_rcx(&mut code, CALLS + 13, 0x2200);
    let mut store = vec![0x48, 0x89, 0x0D]; // mov [rip+slot], rcx
    store.extend_from_slice(&rel(ONEXIT_IAT, CALLS + 27));
    put(&mut code, (CALLS + 20 - 0x1000) as usize, &store);
    let imports = vec![import("_register_onexit_function", ONEXIT_IAT)];
    let found = search(
        &image(code, rdata()),
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert_eq!(
        found.onexit,
        vec![OnexitCall {
            site: BASE + u64::from(CALLS) + 7,
            table: 0x2100,
            slot: ONEXIT_IAT,
        }],
        "the call is read and the store is not"
    );
}

// ===========================================================================
// The kinds and the tier
// ===========================================================================

/// The `_initterm_e` walker the code certified, on an image whose POGO
/// record names `__xc` elsewhere: its table takes no kind, not `__xi`.
#[test]
fn a_certified_initterm_e_of_a_table_no_crt_group_names_is_unclassified_not_xi() {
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
    const WALKER: u32 = 0x1200;
    const OTHER_A: u32 = 0x2140;
    const OTHER_Z: u32 = 0x2150;
    let mut code = vec![0xC3u8; 0x300];
    lea_rcx(&mut code, CALLS, OTHER_A);
    lea_rdx(&mut code, CALLS + 7, OTHER_Z);
    call_near(&mut code, CALLS + 14, WALKER);
    put(&mut code, (WALKER - 0x1000) as usize, INITTERM_E);
    let mut rdata = rdata();
    put(&mut rdata, 0x118, &[0; 8]);
    put(&mut rdata, 0x148, &(BASE + u64::from(ENTRY)).to_le_bytes());
    let groups: &[(u32, u32, &str)] = &[
        (A, 8, ".CRT$XCA"),
        (0x2108, 8, ".CRT$XCU"),
        (Z, 8, ".CRT$XCZ"),
    ];
    let found = search(
        &image(code, rdata),
        &Given {
            imports: Some(&[][..]),
            groups,
            pogo: true,
            certificates: true,
            ..Given::nothing()
        },
    );
    let tables = listed(&found);
    assert!(
        tables.contains(&(CrtTableKind::Unclassified, OTHER_A, OTHER_Z, Tier::Inferred)),
        "the walked table is unclassified: {tables:?}"
    );
    assert!(
        !tables.iter().any(|t| t.0 == CrtTableKind::CInit),
        "no `__xi` is named by a certified walker the POGO record does not name: {tables:?}"
    );
}

/// Two `_initterm` calls naming different tables (and a third repeating
/// one) on an image with no POGO record: neither is `__xc`, each is found
/// once, unclassified, and a table sharing only its start with another is
/// still its own.
#[test]
fn initterm_calls_naming_two_tables_are_two_unclassified_tables_each_found_once() {
    let mut code = rets();
    consumer(&mut code, CALLS, A, Z);
    consumer(&mut code, CALLS + 20, A, Z);
    consumer(&mut code, CALLS + 40, A, Z2);
    let imports = initterm();
    let found = search(
        &image(code, rdata()),
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert_eq!(
        listed(&found),
        vec![
            (CrtTableKind::Unclassified, A, Z, Tier::Inferred),
            (CrtTableKind::Unclassified, A, Z2, Tier::Inferred),
        ],
        "two distinct bounds: no `__xc`, and each table once"
    );
    assert!(coded(&found, CRT_TABLE_BOUNDS_DISAGREE).is_empty());
}

#[test]
fn a_pogo_record_without_a_kinds_groups_is_named_as_such() {
    let found = search(
        &image(rets(), rdata()),
        &Given {
            pogo: true,
            ..Given::nothing()
        },
    );
    let why = reasons(&found, CrtTableKind::CInit);
    assert!(
        why.starts_with("the POGO record names no valid `.CRT$XIA` and `.CRT$XIZ`"),
        "the record is there and names no `__xi`: {why}"
    );
}

/// The POGO record and the consumer agree, and the brackets fail: two of
/// three, the table Inferred with a `PE0248`, not refused.
#[test]
fn brackets_failing_where_the_pogo_record_and_the_consumer_agree_leave_the_table_inferred() {
    let mut rdata = rdata();
    put(&mut rdata, 0x100, &0x77u64.to_le_bytes());
    let mut code = rets();
    consumer(&mut code, CALLS, A, Z);
    let imports = initterm();
    let groups: &[(u32, u32, &str)] = &[(A, 8, ".CRT$XCA"), (Z, 8, ".CRT$XCZ")];
    let found = search(
        &image(code, rdata),
        &Given {
            imports: Some(&imports),
            groups,
            pogo: true,
            ..Given::nothing()
        },
    );
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::CxxInit, A, Z, Tier::Inferred)],
        "two sources agree: the table is kept"
    );
    let disputed = coded(&found, CRT_TABLE_BOUNDS_DISAGREE);
    assert_eq!(disputed.len(), 1, "{disputed:?}");
    assert!(
        disputed[0].contains("two of the three agree"),
        "{disputed:?}"
    );
}

/// Each POGO proof carries its own group's size.
#[test]
fn each_pogo_proof_names_its_own_groups_size() {
    let groups: &[(u32, u32, &str)] = &[
        (A, 8, ".CRT$XCA"),
        (0x2108, 0x10, ".CRT$XCU"),
        (Z, 0x18, ".CRT$XCZ"),
    ];
    let found = search(
        &image(rets(), rdata()),
        &Given {
            groups,
            pogo: true,
            ..Given::nothing()
        },
    );
    let xc = found
        .tables
        .found
        .iter()
        .find(|t| t.kind == CrtTableKind::CxxInit)
        .expect("__xc from the POGO record");
    let sizes: Vec<(String, u32)> = xc
        .proofs
        .iter()
        .filter_map(|p| match p {
            ProofStep::PogoGroup { name, size, .. } => Some((name.clone(), *size)),
            _ => None,
        })
        .collect();
    assert_eq!(
        sizes,
        vec![(".CRT$XCA".to_string(), 8), (".CRT$XCZ".to_string(), 0x18)],
        "each proof names its own group's size"
    );
}

// ===========================================================================
// The bracket bytes
// ===========================================================================

#[test]
fn a_table_of_no_slots_bracketed_by_one_null_word_is_found() {
    let found = one_call(A, A, rets(), rdata());
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::CxxInit, A, A, Tier::Inferred)],
        "first == last is a whole number (zero) of words"
    );
    assert!(found.tables.found[0].entries.is_empty());
}

#[test]
fn bounds_that_are_not_a_whole_number_of_words_apart_are_refused() {
    let found = one_call(A, A + 4, rets(), vec![0u8; 0x300]);
    assert_eq!(listed(&found), vec![], "refused");
    let why = reasons(&found, CrtTableKind::CxxInit);
    assert!(
        why.contains("0x2100..0x2104 is not a whole number of 8-byte words"),
        "{why}"
    );
}

#[test]
fn bounds_off_word_alignment_a_whole_number_of_words_apart_are_a_table() {
    let found = one_call(0x2102, 0x210A, rets(), vec![0u8; 0x300]);
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::CxxInit, 0x2102, 0x210A, Tier::Inferred)],
        "one word apart, both words null"
    );
}

/// A `__x?_z` word that runs past its section's end into the next one is
/// not inside one section.
#[test]
fn a_closing_bracket_straddling_two_sections_is_refused() {
    let mut code = rets();
    consumer(&mut code, CALLS, 0x2FEC, 0x2FFC);
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, vec![0u8; 0x1000]),
            (".data", 0x3000, DATA, vec![0u8; 0x100]),
        ],
        &[],
        CALLS,
    );
    assert_eq!(image.sections()[1].end_rva(), 0x3000);
    let imports = initterm();
    let found = search(
        &image,
        &Given {
            imports: Some(&imports),
            ..Given::nothing()
        },
    );
    assert_eq!(listed(&found), vec![], "refused");
    let why = reasons(&found, CrtTableKind::CxxInit);
    assert!(
        why.contains("0x2fec..0x2ffc does not lie inside one section"),
        "{why}"
    );
}

#[test]
fn brackets_in_an_executable_section_are_refused() {
    let mut code = rets();
    put(&mut code, 0x180, &[0u8; 0x18]);
    let found = one_call(0x1180, 0x1190, code, rdata());
    assert_eq!(listed(&found), vec![], "refused");
    let why = reasons(&found, CrtTableKind::CxxInit);
    assert!(
        why.contains("0x1180..0x1190 lies in the executable section `.text`"),
        "{why}"
    );
}

// ===========================================================================
// The table reader (`crt::table`)
// ===========================================================================

/// `crt::table` over `image` with `tables` as the scan's runs, the bracket
/// as its one proof (so no slot is an entry by the CRT's contract).
fn read_table(image: &PeImage, tables: &[PtrTable], (a, z): (u32, u32)) -> Found {
    let functions = FunctionMap::of(image, None);
    let inputs = Inputs {
        image,
        functions: &functions,
        imports: None,
        groups: &[],
        pogo: false,
        tables,
        width: 8,
        relocated: &[],
        certificates: false,
        named: &[],
    };
    let mut found = Found::default();
    crt::table(
        &mut found,
        &inputs,
        &FunctionEvidence::of(&inputs),
        CrtTableKind::Unclassified,
        (a, z),
        Tier::Candidate,
        vec![ProofStep::CrtBracket { start: a, end: z }],
        &Checkpoint::never(),
    )
    .expect("no probe");
    found
}

#[test]
fn a_slot_naming_the_first_byte_past_the_image_has_no_target() {
    let image = image(rets(), vec![0u8; 0x300]);
    let past = image.size_of_image();
    assert_eq!(past, 0x3000);
    let mut rdata = vec![0u8; 0x300];
    put(&mut rdata, 0x108, &(BASE + past).to_le_bytes());
    let image = self::image(rets(), rdata);
    let found = read_table(&image, &[], (A, Z));
    let targets: Vec<Option<u32>> = found.tables.found[0]
        .entries
        .iter()
        .map(|e| e.target)
        .collect();
    assert_eq!(
        targets,
        vec![None],
        "BASE + SizeOfImage is not inside the image"
    );
}

/// A slot the pointer-table scan proved a function entry is one, though
/// the function map starts nothing there.
#[test]
fn a_slot_the_scans_run_proves_is_a_function_entry_without_a_map_start() {
    let mut rdata = vec![0u8; 0x300];
    put(&mut rdata, 0x108, &(BASE + 0x1010).to_le_bytes());
    let image = image(rets(), rdata);
    assert!(
        FunctionMap::of(&image, None)
            .function_starting_at(0x1010)
            .is_none(),
        "the map starts no function at 0x1010"
    );
    let mut evidence = run(0x3000, 1);
    evidence.slots = vec![BASE + 0x1010];
    let found = read_table(&image, &[evidence], (A, Z));
    assert!(
        coded(&found, CRT_ENTRY_NOT_FUNCTION).is_empty(),
        "the scan's run is evidence: {:?}",
        coded(&found, CRT_ENTRY_NOT_FUNCTION)
    );
}

#[test]
fn a_table_of_exactly_max_slots_is_read_and_one_more_is_refused() {
    let image = image(rets(), vec![0u8; 0x300]);
    for (slots, refused) in [
        (MAX_CRT_TABLE_SLOTS, false),
        (MAX_CRT_TABLE_SLOTS + 1, true),
        (MAX_CRT_TABLE_SLOTS + 2, true),
    ] {
        let z = A + (slots + 1) * 8;
        let found = read_table(&image, &[], (A, z));
        let ceiling = found.partial.iter().find_map(|p| match p {
            PartialReason::Ceiling {
                limit: "MAX_CRT_TABLE_SLOTS",
                reached,
                ..
            } => Some(*reached),
            _ => None,
        });
        if refused {
            assert_eq!(
                ceiling,
                Some(u64::from(slots)),
                "{slots} slots are past MAX_CRT_TABLE_SLOTS and refused"
            );
            assert!(found.tables.found.is_empty());
        } else {
            assert_eq!(ceiling, None, "{slots} slots are within the ceiling");
            assert_eq!(
                found.tables.found[0].entries.len(),
                slots as usize,
                "every slot is read"
            );
        }
    }
}

#[test]
fn a_ninth_stray_slot_is_counted_past_the_listed_eight() {
    let mut rdata = vec![0u8; 0x300];
    for i in 0..9u32 {
        put(
            &mut rdata,
            (0x108 + 8 * i) as usize,
            &(BASE + 0x2280).to_le_bytes(),
        );
    }
    let image = image(rets(), rdata);
    let found = read_table(&image, &[], (A, 0x2150));
    let strays = coded(&found, CRT_ENTRY_NOT_FUNCTION);
    assert_eq!(strays.len(), 1, "{strays:?}");
    assert!(
        strays[0].starts_with("9 slot(s)") && strays[0].contains(" and 1 more)"),
        "eight listed and one counted: {strays:?}"
    );
}

// ===========================================================================
// The bracket alone (design T4)
// ===========================================================================

/// The brackets [`A`] and [`Z`], as the code names them.
const NAMED: &[u32] = &[A, Z];

#[test]
fn a_bracketed_run_nothing_holds_is_a_candidate_table() {
    let tables = [run(A + 8, 1)];
    let found = search(
        &image(rets(), rdata()),
        &Given {
            tables: &tables,
            named: Some(NAMED),
            ..Given::nothing()
        },
    );
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::Unclassified, A, Z, Tier::Candidate)]
    );
}

/// Task K3h-g: the bracket shape alone is no table. One the code names at
/// neither bracket, or at one of the two (a vtable's first slot, named by
/// its vptr stores, is the common case), is no candidate; one the code
/// names at both, as `lea rcx, [a]; lea rdx, [z]` does, is. Measured on a
/// 127 MiB embedded-browser DLL: 6,409 candidates by the shape alone, 29
/// named at both brackets.
#[test]
fn a_bracketed_run_is_a_candidate_only_where_the_code_names_both_brackets() {
    let tables = [run(A + 8, 1)];
    for (named, expected) in [
        (&[][..], vec![]),
        (&[A][..], vec![]),
        (&[Z][..], vec![]),
        (&[A + 8][..], vec![]),
        (
            &[A, A + 8, Z][..],
            vec![(CrtTableKind::Unclassified, A, Z, Tier::Candidate)],
        ),
    ] {
        let found = search(
            &image(rets(), rdata()),
            &Given {
                tables: &tables,
                named: Some(named),
                ..Given::nothing()
            },
        );
        assert_eq!(listed(&found), expected, "named {named:x?}");
    }
    // The code itself, read by the code scan: two `lea`s of the brackets
    // and no consumer call.
    let mut code = rets();
    lea_rcx(&mut code, 0x1100, A);
    lea_rdx(&mut code, 0x1107, Z);
    let found = search(
        &image(code, rdata()),
        &Given {
            tables: &tables,
            ..Given::nothing()
        },
    );
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::Unclassified, A, Z, Tier::Candidate)],
        "the code scan names both brackets"
    );
    let found = search(
        &image(rets(), rdata()),
        &Given {
            tables: &tables,
            ..Given::nothing()
        },
    );
    assert_eq!(listed(&found), vec![], "code of `ret`s names neither");
}

#[test]
fn a_run_without_a_null_bracket_before_it_is_no_table() {
    let mut rdata = rdata();
    put(&mut rdata, 0x100, &5u64.to_le_bytes());
    let tables = [run(A + 8, 1)];
    let found = search(
        &image(rets(), rdata),
        &Given {
            tables: &tables,
            named: Some(NAMED),
            ..Given::nothing()
        },
    );
    assert_eq!(listed(&found), vec![], "the bracket does not hold");
}

/// `(a, z)` of the found table from one consumer call, and the runs; the
/// code names every bracket the tests use.
fn found_table_and_runs(tables: &[PtrTable]) -> Found {
    let mut code = rets();
    consumer(&mut code, CALLS, A, Z);
    let imports = initterm();
    search(
        &image(code, rdata()),
        &Given {
            imports: Some(&imports),
            tables,
            named: Some(&[A, Z, Z + 0x10, 0x2200, 0x2210]),
            ..Given::nothing()
        },
    )
}

#[test]
fn a_run_inside_a_found_table_is_no_second_table() {
    let found = found_table_and_runs(&[run(A + 8, 1)]);
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::CxxInit, A, Z, Tier::Inferred)]
    );
}

/// The run's opening bracket is the found table's closing one: held.
#[test]
fn a_run_opening_on_a_found_tables_closing_bracket_is_no_table() {
    let found = found_table_and_runs(&[run(Z + 8, 1)]);
    assert_eq!(
        listed(&found),
        vec![(CrtTableKind::CxxInit, A, Z, Tier::Inferred)]
    );
}

#[test]
fn a_run_apart_from_a_found_table_is_a_candidate_table() {
    let found = found_table_and_runs(&[run(0x2208, 1)]);
    assert_eq!(
        listed(&found),
        vec![
            (CrtTableKind::CxxInit, A, Z, Tier::Inferred),
            (CrtTableKind::Unclassified, 0x2200, 0x2210, Tier::Candidate),
        ]
    );
}

#[test]
fn a_run_whose_bracket_a_crt_group_holds_is_no_table_and_one_past_the_group_is() {
    let tables = [run(A + 8, 1)];
    for (group, held) in [
        ((A, 8), true),
        ((A, 0x10), true),
        ((A - 8, 8), false),
        ((A - 0x10, 8), false),
    ] {
        let groups = [(group.0, group.1, ".CRT$XCU")];
        let found = search(
            &image(rets(), rdata()),
            &Given {
                groups: &groups,
                pogo: true,
                tables: &tables,
                named: Some(NAMED),
                ..Given::nothing()
            },
        );
        let expected = if held {
            vec![]
        } else {
            vec![(CrtTableKind::Unclassified, A, Z, Tier::Candidate)]
        };
        assert_eq!(
            listed(&found),
            expected,
            "the group {:#x}+{:#x} holds the bracket at {A:#x}: {held}",
            group.0,
            group.1
        );
    }
}

// ===========================================================================
// `__xl`
// ===========================================================================

#[test]
fn pe0256_an_xla_group_that_is_not_one_word_long_disagrees() {
    let groups: &[(u32, u32, &str)] = &[
        (0x1000, 0x20, ".text$mn"),
        (0x2040, 4, ".CRT$XLA"),
        (0x2048, 8, ".CRT$XLB"),
        (0x2050, 8, ".CRT$XLZ"),
    ];
    let map = map_of(&tls_image(Some(groups), 40), &Ceilings::default());
    assert!(
        !map.crt_tables()
            .found
            .iter()
            .any(|t| t.kind == CrtTableKind::TlsCallbacks),
        "no `__xl`"
    );
    let found = map.diagnostics().by_code(TLS_CALLBACKS_DISAGREE);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(
        found[0]
            .message
            .contains("`.CRT$XLA` at 0x2040 (0x4 bytes)"),
        "{}",
        found[0].message
    );
}
