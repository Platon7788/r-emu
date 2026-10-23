//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/certificate.rs` asked for. The record is `rdex/tests/mutants.recorded`.
//!
//! Each test lays an image by hand, builds the sandbox over it and calls one
//! certificate directly, so the verdict it asserts is the certificate's own
//! sentence, not what the map makes of it.

#[allow(unused_imports)]
use super::*;

use crate::data_map::certificate::{self, Role, Verdict};
use crate::limits::{MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_STEPS};
use crate::pe_imports::PeImport;
use crate::sandbox::{SENTINELS, Sandbox};

/// The PE32 test image's base (`test_image::build_file`).
const BASE32: u64 = 0x1000_0000;

fn rel(target: u32, next: u32) -> [u8; 4] {
    ((i64::from(target) - i64::from(next)) as i32).to_le_bytes()
}

/// A correct x64 vector constructor iterator's body, `this` in `rcx` and the
/// constructor in `r9`: three calls, `this` stepped by 0x18 between them.
const VECTOR_TAIL: &[u8] = &[
    0x41, 0xFF, 0xD1, // call r9
    0x48, 0x83, 0xC1, 0x18, // add rcx, 18h
    0x41, 0xFF, 0xD1, // call r9
    0x48, 0x83, 0xC1, 0x18, // add rcx, 18h
    0x41, 0xFF, 0xD1, // call r9
    0xC3, // ret
];

/// `prefix` then [`VECTOR_TAIL`].
fn vector(prefix: &[u8]) -> Vec<u8> {
    let mut code = prefix.to_vec();
    code.extend_from_slice(VECTOR_TAIL);
    code
}

/// An x64 image: `.text` at 0x1000 holding `code`, and, when given,
/// `.rdata` at 0x2000.
fn image64(code: Vec<u8>, rdata: Option<Vec<u8>>, directories: &[(usize, u32, u32)]) -> PeImage {
    let mut sections = vec![(".text", 0x1000, CODE, code)];
    if let Some(rdata) = rdata {
        sections.push((".rdata", 0x2000, RDATA, rdata));
    }
    test_image::build(true, &sections, directories, 0x1000)
}

fn sandbox<'a>(image: &'a PeImage, imports: &'a [PeImport]) -> Sandbox<'a> {
    match Sandbox::new(image, Some(imports)) {
        Ok(sandbox) => sandbox,
        Err(verdict) => panic!("the sandbox fits the test image: {verdict:?}"),
    }
}

/// The vector constructor certificate of the function at RVA 0x1000.
fn vector_verdict(image: &PeImage, imports: &[PeImport]) -> Verdict {
    let sandbox = sandbox(image, imports);
    certificate::certify_vector_constructor(&sandbox, image.base() + 0x1000, &Checkpoint::never())
        .expect("no probe")
}

fn refusal(verdict: &Verdict) -> &str {
    match verdict {
        Verdict::Refused(why) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn assert_vector_certified(verdict: &Verdict, what: &str) {
    assert!(
        matches!(
            verdict,
            Verdict::Certified {
                role: Role::VectorConstructor,
                ..
            }
        ),
        "{what}: expected the vector constructor certified, got {verdict:?}"
    );
}

// ===========================================================================
// The TLS template (`Sandbox::tls_template`)
// ===========================================================================

/// An x64 image whose TLS directory (`.rdata` 0x2000) states a template of
/// four raw bytes `5A 11 22 33` at 0x2100 and `total - 4` bytes of zero fill;
/// its function reads the template's first byte through `gs:[58h]` and runs
/// [`VECTOR_TAIL`] only when it is 0x5A.
fn tls_image(total: u32) -> PeImage {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x00, &(BASE + 0x2100).to_le_bytes()); // StartAddressOfRawData
    put(&mut rdata, 0x08, &(BASE + 0x2104).to_le_bytes()); // EndAddressOfRawData
    put(&mut rdata, 0x10, &(BASE + 0x2120).to_le_bytes()); // AddressOfIndex
    put(&mut rdata, 0x18, &0u64.to_le_bytes()); // AddressOfCallBacks
    put(&mut rdata, 0x20, &(total - 4).to_le_bytes()); // SizeOfZeroFill
    put(&mut rdata, 0x100, &[0x5A, 0x11, 0x22, 0x33]);
    rdata.resize(0x200, 0);
    let code = vector(&[
        0x65,
        0x48,
        0x8B,
        0x04,
        0x25,
        0x58,
        0,
        0,
        0, // mov rax, gs:[58h]
        0x48,
        0x8B,
        0x00, // mov rax, [rax]
        0x80,
        0x38,
        0x5A, // cmp byte [rax], 5Ah
        0x75,
        VECTOR_TAIL.len() as u8 - 1, // jne the tail's ret
    ]);
    image64(code, Some(rdata), &[(9, 0x2000, 40)])
}

#[test]
fn the_tls_copy_holds_the_images_template_bytes() {
    let image = tls_image(0x20);
    assert_vector_certified(
        &vector_verdict(&image, &[]),
        "the TLS block's first byte is the template's 0x5A",
    );
}

#[test]
fn a_tls_template_of_exactly_the_room_below_the_import_stubs_is_copied() {
    // IMPORTS_AT - TLS_BLOCK_AT = 0xE0000: a template of that size fits.
    let image = tls_image(0xE_0000);
    assert_vector_certified(
        &vector_verdict(&image, &[]),
        "a 0xE0000-byte template fills the room exactly and is copied",
    );
}

#[test]
fn a_tls_template_one_byte_past_the_room_is_not_copied() {
    // 0xE0001 bytes: no copy, so the TLS array holds zeros and the function's
    // read through it lands at 0.
    let image = tls_image(0xE_0001);
    let verdict = vector_verdict(&image, &[]);
    assert_eq!(
        refusal(&verdict),
        "a read of 1 byte(s) at 0x0, outside the image and the sandbox",
        "a template one byte larger than the room is not copied"
    );
}

// ===========================================================================
// Tripwires and sentinels (`Sandbox::tripwire`, `on_code`)
// ===========================================================================

#[test]
fn calling_the_destructor_is_calling_tripwire_zero() {
    let image = image64(
        vec![
            0x48, 0x8B, 0x44, 0x24, 0x28, // mov rax, [rsp+28h] (the destructor)
            0xFF, 0xD0, // call rax
            0xC3,
        ],
        None,
        &[],
    );
    assert_eq!(
        refusal(&vector_verdict(&image, &[])),
        "it called the tripwire 0, a word outside the bounds it was given"
    );
}

#[test]
fn entering_tripwire_zero_at_its_sixth_byte_is_not_a_sentinels_ret() {
    // Offset 5 of the first tripwire is where a sentinel keeps its `ret`; the
    // index (SENTINELS) is past the sentinels, so it is a bad entry.
    let image = image64(
        vec![
            0x48, 0x8B, 0x44, 0x24, 0x28, // mov rax, [rsp+28h] (tripwire 0)
            0x48, 0x83, 0xC0, 0x05, // add rax, 5
            0xFF, 0xE0, // jmp rax
        ],
        None,
        &[],
    );
    let verdict = vector_verdict(&image, &[]);
    let why = refusal(&verdict);
    assert!(
        why.starts_with("execution entered a sentinel at ")
            && why.ends_with(", not at its first byte"),
        "expected the entry at a tripwire's sixth byte refused as one not at a stub's first byte: {why}"
    );
}

// ===========================================================================
// The step budget (`on_code`)
// ===========================================================================

#[test]
fn a_function_of_exactly_max_certificate_steps_instructions_is_certified() {
    let with_nops = |n: usize| {
        let image = image64(vector(&vec![0x90u8; n]), None, &[]);
        vector_verdict(&image, &[])
    };
    let Verdict::Certified { steps: tail, .. } = with_nops(0) else {
        panic!("the tail alone is certified: {:?}", with_nops(0));
    };
    let fill = (MAX_CERTIFICATE_STEPS - tail) as usize;
    assert_eq!(
        with_nops(fill),
        Verdict::Certified {
            role: Role::VectorConstructor,
            steps: MAX_CERTIFICATE_STEPS
        },
        "a run of exactly MAX_CERTIFICATE_STEPS instructions is within the budget"
    );
    assert_eq!(
        with_nops(fill + 1),
        Verdict::Budget {
            limit: "MAX_CERTIFICATE_STEPS",
            cap: MAX_CERTIFICATE_STEPS,
            reached: MAX_CERTIFICATE_STEPS
        },
        "one instruction more is past the budget"
    );
}

// ===========================================================================
// The page budget (`run`'s count, `page_in`, `on_mem_fault`'s last byte)
// ===========================================================================

/// The pages a run maps before any image page: the sentinels, the table,
/// the thread block, the TLS array and the 16-page stack.
const SANDBOX_PAGES: usize = 20;

/// An x64 image whose function reads the last qword of each of the first
/// `touched` pages of a 493-page `.rdata`, then runs [`VECTOR_TAIL`].
fn paging_image(touched: u32) -> PeImage {
    let mut code = vec![0x48, 0x8D, 0x1D]; // lea rbx, [.rdata + 0xFF8]
    code.extend_from_slice(&rel(0x2FF8, 0x1007));
    code.push(0xBA); // mov edx, touched
    code.extend_from_slice(&touched.to_le_bytes());
    code.extend_from_slice(&[
        0x48, 0x8B, 0x03, // loop: mov rax, [rbx]
        0x48, 0x81, 0xC3, 0x00, 0x10, 0x00, 0x00, // add rbx, 1000h
        0xFF, 0xCA, // dec edx
        0x75, 0xF2, // jnz loop
    ]);
    image64(vector(&code), Some(vec![0u8; 493 * 0x1000]), &[])
}

#[test]
fn a_run_that_maps_exactly_max_certificate_pages_is_certified() {
    // The sandbox's pages, the code page, and 491 data pages: 512. An odd
    // count, so a fault that also mapped the page after the qword's last
    // byte would need one page more.
    let touched = (MAX_CERTIFICATE_PAGES - SANDBOX_PAGES - 1) as u32;
    assert_eq!(touched, 491);
    assert_vector_certified(
        &vector_verdict(&paging_image(touched), &[]),
        "a run mapping exactly MAX_CERTIFICATE_PAGES pages, each read ending on its page's last byte",
    );
}

#[test]
fn a_run_that_needs_one_page_past_max_certificate_pages_reaches_the_budget() {
    let touched = (MAX_CERTIFICATE_PAGES - SANDBOX_PAGES) as u32;
    assert_eq!(
        vector_verdict(&paging_image(touched), &[]),
        Verdict::Budget {
            limit: "MAX_CERTIFICATE_PAGES",
            cap: MAX_CERTIFICATE_PAGES as u64,
            reached: MAX_CERTIFICATE_PAGES as u64
        },
        "the sandbox's 20 pages, the code page and 492 data pages are one past the budget"
    );
}

// ===========================================================================
// Which image pages execute (`page_in`)
// ===========================================================================

/// The refusal of a fetch from the data page at `va`.
fn no_execution_at(why: &str, va: u64) {
    assert!(
        why.starts_with("execution of ")
            && why.contains(&format!("at {va:#x}, which the sandbox does not allow")),
        "expected a fetch from the data page at {va:#x} refused: {why}"
    );
}

#[test]
fn a_data_page_just_below_a_code_section_does_not_execute() {
    // `.rdata` at 0x1000 holds a `ret`; `.text` starts at 0x2000, where the
    // data page ends.
    let mut code = vec![0xE9]; // jmp 0x1000
    code.extend_from_slice(&rel(0x1000, 0x2005));
    let image = test_image::build(
        true,
        &[
            (".rdata", 0x1000, RDATA, vec![0xC3; 0x10]),
            (".text", 0x2000, CODE, code),
        ],
        &[],
        0x2000,
    );
    let sandbox = sandbox(&image, &[]);
    let verdict =
        certificate::certify_vector_constructor(&sandbox, BASE + 0x2000, &Checkpoint::never())
            .expect("no probe");
    no_execution_at(refusal(&verdict), BASE + 0x1000);
}

#[test]
fn a_data_page_just_above_a_code_section_does_not_execute() {
    // `.text` fills 0x1000..0x2000 exactly; `.rdata` at 0x2000 holds a `ret`.
    let mut code = vec![0xE9]; // jmp 0x2000
    code.extend_from_slice(&rel(0x2000, 0x1005));
    code.resize(0x1000, 0xC3);
    let image = image64(code, Some(vec![0xC3; 0x10]), &[]);
    no_execution_at(refusal(&vector_verdict(&image, &[])), BASE + 0x2000);
}

// ===========================================================================
// Faults (`in_image`, `on_mem_fault`, `on_interrupt`)
// ===========================================================================

#[test]
fn a_read_at_the_images_end_is_outside_the_image() {
    // `.text` alone: SizeOfImage is 0x2000, and the read is of its first
    // byte past the end.
    let mut prefix = vec![0x8A, 0x05]; // mov al, [rip + to the end]
    prefix.extend_from_slice(&rel(0x2000, 0x1006));
    let image = image64(vector(&prefix), None, &[]);
    assert_eq!(image.size_of_image(), 0x2000);
    assert_eq!(
        refusal(&vector_verdict(&image, &[])),
        format!(
            "a read of 1 byte(s) at {:#x}, outside the image and the sandbox",
            BASE + 0x2000
        )
    );
}

#[test]
fn a_write_to_an_image_page_not_yet_mapped_is_not_paged_in() {
    let mut prefix = vec![0x88, 0x05]; // mov [rip + .rdata], al
    prefix.extend_from_slice(&rel(0x2000, 0x1006));
    let image = image64(vector(&prefix), Some(vec![0u8; 0x10]), &[]);
    assert_eq!(
        refusal(&vector_verdict(&image, &[])),
        format!(
            "a write of 1 byte(s) at {:#x}, outside the image and the sandbox",
            BASE + 0x2000
        ),
        "a write fault is answered before any paging in"
    );
}

#[test]
fn an_interrupt_ends_the_run() {
    let image = image64(vector(&[0xCC]), None, &[]); // int3
    assert_eq!(
        refusal(&vector_verdict(&image, &[])),
        "an interrupt or system call (0x3): the sandbox makes no host call"
    );
}

/// One import, `KERNEL32.dll!Sleep`, its IAT slot at `.rdata` 0x2000.
fn sleep() -> Vec<PeImport> {
    vec![PeImport {
        library: "KERNEL32.dll".to_string(),
        name: ImportName::Named("Sleep".to_string()),
        iat_rva: 0x2000,
    }]
}

#[test]
fn a_fetch_one_past_the_last_import_stub_is_no_import() {
    let mut code = vec![0x48, 0x8B, 0x05]; // mov rax, [rip + the IAT slot]
    code.extend_from_slice(&rel(0x2000, 0x1007));
    code.extend_from_slice(&[
        0x48, 0xFF, 0xC0, // inc rax
        0xFF, 0xE0, // jmp rax
    ]);
    let image = image64(code, Some(vec![0u8; 0x10]), &[]);
    let verdict = vector_verdict(&image, &sleep());
    let why = refusal(&verdict);
    assert!(
        why.starts_with("a fetch of ") && why.ends_with(", outside the image and the sandbox"),
        "expected the address one past the only import stub fetched as no import: {why}"
    );
}

#[test]
fn reaching_an_import_refuses_a_certificate_that_wants_none() {
    let mut code = vec![0xFF, 0x15]; // call [rip + the IAT slot]
    code.extend_from_slice(&rel(0x2000, 0x1006));
    code.push(0xC3);
    let image = image64(code, Some(vec![0u8; 0x10]), &[]);
    assert_eq!(
        refusal(&vector_verdict(&image, &sleep())),
        "it reached the import `KERNEL32.dll!Sleep`, which the sandbox does not run"
    );
}

// ===========================================================================
// The verdicts (`ended_wrong`, the certificates)
// ===========================================================================

#[test]
fn an_atexit_candidate_that_returns_reached_no_import() {
    let image = image64(vec![0xC3], None, &[]);
    let sandbox = sandbox(&image, &[]);
    let verdict = certificate::certify_atexit(&sandbox, BASE + 0x1000, &Checkpoint::never())
        .expect("no probe");
    assert_eq!(
        refusal(&verdict),
        "it returned without reaching an atexit-family import"
    );
}

#[test]
fn a_walker_that_stops_on_non_zero_but_returns_zero_is_neither_initterm() {
    // `_initterm_e`'s walk, its stop on S4's non-zero return jumping to the
    // `xor eax, eax` instead of past it: it returns 0 both times.
    let walker: &[u8] = &[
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
        0x75, 0x09, // jne zero
        0x48, 0x83, 0xC3, 0x08, // skip: add rbx, 8
        0x48, 0x39, 0xFB, // cmp rbx, rdi
        0x75, 0xE9, // jne loop
        0x31, 0xC0, // zero: xor eax, eax
        0x48, 0x83, 0xC4, 0x28, // add rsp, 28h
        0x5F, 0x5B, // pop rdi; pop rbx
        0xC3, // done: ret
    ];
    let image = image64(walker.to_vec(), None, &[]);
    let sandbox = sandbox(&image, &[]);
    let verdict = certificate::certify_initterm(&sandbox, BASE + 0x1000, &Checkpoint::never())
        .expect("no probe");
    let why = refusal(&verdict);
    assert!(
        why.starts_with(
            "on the table [S3, S4, S5] with S4 returning 0x5a it called S3, S4 and returned 0x0: "
        ),
        "expected a stop at S4 that returns 0, not S4's value, refused: {why}"
    );
}

#[test]
fn a_dyn_tls_init_table_of_exactly_max_certificate_sentinels_slots_is_certified() {
    let slots = SENTINELS as u32;
    let a = 0x2000u32;
    let z = a + (slots + 1) * 8;
    let mut code = vec![0x48, 0x8D, 0x1D]; // lea rbx, [a + 8]
    code.extend_from_slice(&rel(a + 8, 0x1007));
    code.extend_from_slice(&[0x48, 0x8D, 0x3D]); // lea rdi, [z]
    code.extend_from_slice(&rel(z, 0x100E));
    code.extend_from_slice(&[
        0x48, 0x8B, 0x03, // loop: mov rax, [rbx]
        0x48, 0x85, 0xC0, // test rax, rax
        0x74, 0x02, // je skip
        0xFF, 0xD0, // call rax
        0x48, 0x83, 0xC3, 0x08, // skip: add rbx, 8
        0x48, 0x39, 0xFB, // cmp rbx, rdi
        0x75, 0xED, // jne loop
        0xC3,
    ]);
    let image = image64(code, Some(vec![0u8; (z - a + 8) as usize]), &[]);
    let sandbox = sandbox(&image, &[]);
    let verdict = certificate::certify_dyn_tls_init(
        &sandbox,
        BASE + 0x1000,
        (BASE + u64::from(a), BASE + u64::from(z)),
        &Checkpoint::never(),
    )
    .expect("no probe");
    assert!(
        matches!(
            verdict,
            Verdict::Certified {
                role: Role::DynTlsInit,
                ..
            }
        ),
        "a table of exactly {SENTINELS} slots, each walked in order, is certified: {verdict:?}"
    );
}

#[test]
fn a_vector_constructor_that_calls_three_times_on_the_first_element_is_refused() {
    let image = image64(
        vec![
            0x41, 0xFF, 0xD1, // call r9
            0x41, 0xFF, 0xD1, // call r9
            0x41, 0xFF, 0xD1, // call r9
            0xC3,
        ],
        None,
        &[],
    );
    let verdict = vector_verdict(&image, &[]);
    let why = refusal(&verdict);
    assert!(
        why.starts_with("handed an array of 3 elements of 0x18 bytes at ")
            && why.contains("it called S0, S0, S0 with this = "),
        "three calls with `this` always the first element are refused: {why}"
    );
}

#[test]
fn an_x86_vector_constructor_is_certified_with_this_the_low_32_bits() {
    // `__stdcall` (array, size, count, ctor, dtor), `this` in ecx.
    let code = vec![
        0x53, 0x56, 0x57, // push ebx; push esi; push edi
        0x8B, 0x5C, 0x24, 0x10, // mov ebx, [esp+10h] (array)
        0x8B, 0x74, 0x24, 0x18, // mov esi, [esp+18h] (count)
        0x8B, 0x7C, 0x24, 0x1C, // mov edi, [esp+1Ch] (ctor)
        0x85, 0xF6, // loop: test esi, esi
        0x74, 0x0B, // jz done
        0x89, 0xD9, // mov ecx, ebx
        0xFF, 0xD7, // call edi
        0x03, 0x5C, 0x24, 0x14, // add ebx, [esp+14h] (size)
        0x4E, // dec esi
        0xEB, 0xF1, // jmp loop
        0x5F, 0x5E, 0x5B, // done: pop edi; pop esi; pop ebx
        0xC2, 0x14, 0x00, // ret 14h
    ];
    let image = test_image::build(false, &[(".text", 0x1000, CODE, code)], &[], 0x1000);
    assert_eq!(image.base(), BASE32);
    assert_vector_certified(
        &vector_verdict(&image, &[]),
        "an x86 iterator calling the constructor with ecx = each element",
    );
}
