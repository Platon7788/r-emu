//! Task R22 S1: what the sandbox gained when it moved down from `data_map`
//! — `Word::Value`, the thread block's fields, `Ending::Interrupt`, the
//! stack-page log, the executed encodings and the listed endings. The
//! sandbox's older behaviour is held by `data_map`'s certificate tests.

use super::*;
use crate::function_map::test_image::{self, CODE, RDATA};
use iced_x86::Code;

/// The PE32+ test image's base (`test_image::build_file`).
const BASE64: u64 = 0x1_4000_0000;
/// The PE32 test image's base.
const BASE32: u64 = 0x1000_0000;

fn rel(target: u32, next: u32) -> [u8; 4] {
    ((i64::from(target) - i64::from(next)) as i32).to_le_bytes()
}

/// An image of the given width: `.text` at 0x1000 holding `code` and, when
/// given, `.rdata` at 0x2000.
fn image(wide: bool, code: Vec<u8>, rdata: Option<Vec<u8>>) -> PeImage {
    let mut sections = vec![(".text", 0x1000, CODE, code)];
    if let Some(rdata) = rdata {
        sections.push((".rdata", 0x2000, RDATA, rdata));
    }
    test_image::build(wide, &sections, &[], 0x1000)
}

fn sandbox<'a>(image: &'a PeImage, imports: &'a [PeImport]) -> Sandbox<'a> {
    Sandbox::new(image, Some(imports)).expect("the sandbox fits the test image")
}

fn spec(entry: u64) -> Spec<'static> {
    Spec {
        entry,
        args: &[],
        callee_pops: false,
        table: &[],
        overrides: &[],
        returns: &[],
        stack_limit: None,
        registers: &[],
        sp_bias: 0,
        x87: None,
    }
}

fn run(sandbox: &Sandbox<'_>, spec: &Spec<'_>) -> Run {
    sandbox
        .run(spec, &Checkpoint::never())
        .expect("the sandbox lays the run")
}

/// Run `code` at RVA 0x1000 of an x64 image with no imports.
fn run64(code: &[u8]) -> (Run, Sandbox<'static>) {
    let image: &'static PeImage = Box::leak(Box::new(image(true, code.to_vec(), None)));
    let sandbox = sandbox(image, &[]);
    (run(&sandbox, &spec(BASE64 + 0x1000)), sandbox)
}

/// Run `code` at RVA 0x1000 of an x86 image with no imports.
fn run32(code: &[u8]) -> (Run, Sandbox<'static>) {
    let image: &'static PeImage = Box::leak(Box::new(image(false, code.to_vec(), None)));
    let sandbox = sandbox(image, &[]);
    (run(&sandbox, &spec(BASE32 + 0x1000)), sandbox)
}

/// `mov rax, gs:[offset]; ret`.
fn read_gs(offset: u8) -> Vec<u8> {
    vec![0x65, 0x48, 0x8B, 0x04, 0x25, offset, 0, 0, 0, 0xC3]
}

/// `mov eax, fs:[offset]; ret`.
fn read_fs(offset: u8) -> Vec<u8> {
    vec![0x64, 0xA1, offset, 0, 0, 0, 0xC3]
}

fn returned(run: &Run) {
    assert_eq!(run.ending, Ending::Returned, "the run returns: {run:?}");
}

// ===========================================================================
// The thread block's fields
// ===========================================================================

#[test]
fn the_x64_thread_block_names_its_stack_itself_and_a_process_block() {
    for (offset, field) in [
        (0x08, "StackBase"),
        (0x10, "StackLimit"),
        (0x30, "Self"),
        (0x60, "ProcessEnvironmentBlock"),
    ] {
        let (run, sandbox) = run64(&read_gs(offset));
        returned(&run);
        let (_, top) = sandbox.stack();
        let want = match field {
            "StackBase" => top,
            // The design's figure (task R22 §3.4), not the constant.
            "StackLimit" => top - 0x4000,
            "Self" => sandbox.teb(),
            _ => sandbox.peb(),
        };
        assert_eq!(run.rax, want, "gs:[{offset:#x}], {field}");
    }
}

#[test]
fn the_x86_thread_block_names_its_stack_itself_and_a_process_block() {
    for (offset, field) in [
        (0x04, "StackBase"),
        (0x08, "StackLimit"),
        (0x18, "Self"),
        (0x30, "ProcessEnvironmentBlock"),
    ] {
        let (run, sandbox) = run32(&read_fs(offset));
        returned(&run);
        let (_, top) = sandbox.stack();
        let want = match field {
            "StackBase" => top,
            "StackLimit" => top - 0x4000,
            "Self" => sandbox.teb(),
            _ => sandbox.peb(),
        };
        assert_eq!(
            run.rax & 0xFFFF_FFFF,
            want & 0xFFFF_FFFF,
            "fs:[{offset:#x}], {field}"
        );
    }
}

#[test]
fn the_stack_limit_is_the_runs_when_it_states_one() {
    let image = image(true, read_gs(0x10), None);
    let sandbox = sandbox(&image, &[]);
    let limit = sandbox.start_top() - 0x10_0000;
    let run = run(
        &sandbox,
        &Spec {
            stack_limit: Some(limit),
            ..spec(BASE64 + 0x1000)
        },
    );
    returned(&run);
    assert_eq!(run.rax, limit);
}

#[test]
fn the_process_block_reads_as_zeros_and_costs_a_page_only_when_read() {
    // mov rax, gs:[60h]; mov rax, [rax + 10h]; ret
    let mut code = read_gs(0x60);
    code.pop();
    code.extend_from_slice(&[0x48, 0x8B, 0x40, 0x10, 0xC3]);
    let (reads, _) = run64(&code);
    returned(&reads);
    assert_eq!(reads.rax, 0, "the process block is zeroed");
    let (skips, _) = run64(&read_gs(0x60));
    returned(&skips);
    assert_eq!(
        reads.pages,
        skips.pages + 1,
        "reading the process block maps its page and counts it"
    );
}

#[test]
fn a_write_to_the_process_block_ends_the_run() {
    // mov rax, gs:[60h]; mov rcx, [rax]; mov [rax], cl; ret
    let mut code = read_gs(0x60);
    code.pop();
    code.extend_from_slice(&[0x48, 0x8B, 0x08, 0x88, 0x08, 0xC3]);
    let (run, _) = run64(&code);
    let Ending::Fault(why) = &run.ending else {
        panic!("a write to the read-only process block faults: {run:?}");
    };
    assert!(why.starts_with("a write of 1 byte(s) at "), "{why}");
}

/// A write or a fetch is never what maps the process block's page (only a
/// read is), and its refusal names the block rather than calling it outside
/// the sandbox (review M-3).
#[test]
fn a_write_or_a_fetch_before_any_read_of_the_process_block_names_it() {
    // mov rax, gs:[60h]; mov [rax], al; ret
    let mut write = read_gs(0x60);
    write.pop();
    write.extend_from_slice(&[0x88, 0x00, 0xC3]);
    // mov rax, gs:[60h]; jmp rax
    let mut fetch = read_gs(0x60);
    fetch.pop();
    fetch.extend_from_slice(&[0xFF, 0xE0]);
    for (code, what) in [(write, "a write"), (fetch, "a fetch")] {
        let (run, sandbox) = run64(&code);
        let Ending::Fault(why) = &run.ending else {
            panic!("{what} to the process block faults: {run:?}");
        };
        assert!(
            why.starts_with(&format!("{what} of "))
                && why.ends_with(&format!(
                    "at {:#x}, the sandbox's process block, which is read-only and not executable",
                    sandbox.peb()
                )),
            "{why}"
        );
    }
}

// ===========================================================================
// Word::Value
// ===========================================================================

#[test]
fn a_value_word_is_laid_as_itself_in_the_table_and_over_the_image() {
    const K: u64 = 0x0000_2B99_2DDF_A232;
    // mov rax, [rcx]; add rax, [rip + .rdata]; ret
    let mut code = vec![0x48, 0x8B, 0x01, 0x48, 0x03, 0x05];
    code.extend_from_slice(&rel(0x2000, 0x100A));
    code.push(0xC3);
    let image = image(true, code, Some(vec![0u8; 0x10]));
    let sandbox = sandbox(&image, &[]);
    let table = sandbox.table();
    let run = run(
        &sandbox,
        &Spec {
            args: &[table],
            table: &[Word::Value(K)],
            overrides: &[(BASE64 + 0x2000, Word::Value(1))],
            ..spec(BASE64 + 0x1000)
        },
    );
    returned(&run);
    assert_eq!(run.rax, K + 1);
}

#[test]
fn an_x86_value_word_is_laid_as_its_low_32_bits() {
    // mov eax, [0x10002000]; ret
    let mut code = vec![0xA1];
    code.extend_from_slice(&0x1000_2000u32.to_le_bytes());
    code.push(0xC3);
    let image = image(false, code, Some(vec![0u8; 0x10]));
    let sandbox = sandbox(&image, &[]);
    let run = run(
        &sandbox,
        &Spec {
            overrides: &[(BASE32 + 0x2000, Word::Value(0x1_BB40_E64E))],
            ..spec(BASE32 + 0x1000)
        },
    );
    returned(&run);
    assert_eq!(run.rax & 0xFFFF_FFFF, 0xBB40_E64E);
}

// ===========================================================================
// Ending::Interrupt and the listed endings
// ===========================================================================

#[test]
fn int_29h_ends_the_run_with_its_vector_and_code_and_code_2_is_listed() {
    // mov ecx, 2; int 29h
    let (run, sandbox) = run64(&[0xB9, 0x02, 0, 0, 0, 0xCD, 0x29]);
    assert_eq!(
        run.ending,
        Ending::Interrupt {
            vector: 0x29,
            code: 2
        }
    );
    assert_eq!(sandbox.listed_ending(&run), Some(ListedEnding::FastFail));
    let (run, sandbox) = run32(&[0xB9, 0x02, 0, 0, 0, 0xCD, 0x29]);
    assert_eq!(
        run.ending,
        Ending::Interrupt {
            vector: 0x29,
            code: 2
        }
    );
    assert_eq!(sandbox.listed_ending(&run), Some(ListedEnding::FastFail));
}

/// One REP instruction is as much work as its count says. A run is bounded by
/// the elements it repeats as well as by its instructions.
#[test]
fn a_run_that_only_repeats_is_ended_before_its_instruction_budget() {
    let mut code = vec![0x48, 0xBE]; // mov rsi, the image's first code page
    code.extend((BASE64 + 0x1000).to_le_bytes());
    code.extend([0xB9, 0x00, 0x10, 0, 0]); // mov ecx, 0x1000
    code.extend([0xF3, 0xAC]); // rep lodsb
    code.extend([0x48, 0x81, 0xEE, 0x00, 0x10, 0, 0]); // sub rsi, 0x1000
    code.extend([0xEB, 0xF0]); // back to the mov ecx
    let (run, _) = run64(&code);
    assert_eq!(run.ending, Ending::Steps, "{run:?}");
    assert!(run.steps < MAX_CERTIFICATE_STEPS, "{} steps", run.steps);
}

#[test]
fn another_fast_fail_code_or_another_interrupt_is_not_listed() {
    let (run, sandbox) = run64(&[0xB9, 0x07, 0, 0, 0, 0xCD, 0x29]);
    assert_eq!(
        run.ending,
        Ending::Interrupt {
            vector: 0x29,
            code: 7
        }
    );
    assert_eq!(sandbox.listed_ending(&run), None);
    let (run, sandbox) = run64(&[0xB9, 0x02, 0, 0, 0, 0xCC]); // int3
    assert_eq!(run.ending, Ending::Interrupt { vector: 3, code: 2 });
    assert_eq!(sandbox.listed_ending(&run), None);
    let (run, sandbox) = run64(&[0xC3]);
    returned(&run);
    assert_eq!(sandbox.listed_ending(&run), None);
}

fn one_import(library: &str, function: &str) -> Vec<PeImport> {
    vec![PeImport {
        library: library.to_string(),
        name: ImportName::Named(function.to_string()),
        iat_rva: 0x2000,
    }]
}

/// x64: `mov ecx, argument; call [rip + the IAT slot]`.
fn call_import64(argument: u8, imports: &[PeImport]) -> Option<ListedEnding> {
    let mut code = vec![0xB9, argument, 0, 0, 0, 0xFF, 0x15];
    code.extend_from_slice(&rel(0x2000, 0x100B));
    code.push(0xC3);
    let image = image(true, code, Some(vec![0u8; 0x10]));
    let sandbox = sandbox(&image, imports);
    let run = run(&sandbox, &spec(BASE64 + 0x1000));
    assert_eq!(run.ending, Ending::Import(0), "{run:?}");
    sandbox.listed_ending(&run)
}

/// x86: `push argument; call [the IAT slot]` (`__stdcall`).
fn call_import32(argument: u8, imports: &[PeImport]) -> Option<ListedEnding> {
    let mut code = vec![0x6A, argument, 0xFF, 0x15];
    code.extend_from_slice(&0x1000_2000u32.to_le_bytes());
    code.push(0xC3);
    let image = image(false, code, Some(vec![0u8; 0x10]));
    let sandbox = sandbox(&image, imports);
    let run = run(&sandbox, &spec(BASE32 + 0x1000));
    assert_eq!(run.ending, Ending::Import(0), "{run:?}");
    sandbox.listed_ending(&run)
}

#[test]
fn the_processor_feature_test_is_listed_only_for_pf_fastfail_available() {
    let kernel32 = one_import("KERNEL32.dll", "IsProcessorFeaturePresent");
    assert_eq!(
        call_import64(23, &kernel32),
        Some(ListedEnding::ProcessorFeatureTest)
    );
    assert_eq!(
        call_import32(23, &kernel32),
        Some(ListedEnding::ProcessorFeatureTest)
    );
    assert_eq!(call_import64(10, &kernel32), None);
    assert_eq!(call_import32(10, &kernel32), None);
}

/// System32 DLLs linked through the API sets import the feature test from
/// `api-ms-win-core-processthreads-l1-1-1` (review I-1, measured with
/// dumpbin on `AccountHealth.dll` and `aadcloudap.dll`).
#[test]
fn the_processor_feature_test_through_its_api_set_is_listed() {
    let imports = one_import(
        "api-ms-win-core-processthreads-l1-1-1.dll",
        "IsProcessorFeaturePresent",
    );
    assert_eq!(
        call_import64(23, &imports),
        Some(ListedEnding::ProcessorFeatureTest)
    );
    assert_eq!(
        call_import32(23, &imports),
        Some(ListedEnding::ProcessorFeatureTest)
    );
}

#[test]
fn raise_fail_fast_exception_is_listed() {
    let imports = one_import("KERNEL32.dll", "RaiseFailFastException");
    assert_eq!(
        call_import64(0, &imports),
        Some(ListedEnding::RaiseFailFast)
    );
    assert_eq!(
        call_import32(0, &imports),
        Some(ListedEnding::RaiseFailFast)
    );
}

#[test]
fn an_unlisted_import_is_no_listed_ending() {
    for function in ["UnhandledExceptionFilter", "TerminateProcess", "Sleep"] {
        let imports = one_import("KERNEL32.dll", function);
        assert_eq!(call_import64(23, &imports), None, "{function}");
    }
}

#[test]
fn the_listed_imports_are_matched_by_library_and_function() {
    let cases: [(&str, u64, Option<ListedEnding>); 12] = [
        (
            "KERNEL32.dll!IsProcessorFeaturePresent",
            23,
            Some(ListedEnding::ProcessorFeatureTest),
        ),
        (
            "kernel32!IsProcessorFeaturePresent",
            23,
            Some(ListedEnding::ProcessorFeatureTest),
        ),
        (
            "api-ms-win-core-processthreads-l1-1-1.dll!IsProcessorFeaturePresent",
            23,
            Some(ListedEnding::ProcessorFeatureTest),
        ),
        (
            "api-ms-win-core-processthreads-.dll!IsProcessorFeaturePresent",
            23,
            None,
        ),
        // No API set of this name exists (review I-1).
        (
            "api-ms-win-core-processorthreads-l1-1-0.dll!IsProcessorFeaturePresent",
            23,
            None,
        ),
        ("USER32.dll!IsProcessorFeaturePresent", 23, None),
        ("KERNEL32.dll!IsProcessorFeaturePresent", 22, None),
        (
            "kernelbase.dll!RaiseFailFastException",
            0,
            Some(ListedEnding::RaiseFailFast),
        ),
        (
            "api-ms-win-core-errorhandling-l1-1-2.dll!RaiseFailFastException",
            0,
            Some(ListedEnding::RaiseFailFast),
        ),
        ("ntdll.dll!RaiseFailFastException", 0, None),
        ("KERNEL32.dll!raisefailfastexception", 0, None),
        ("KERNEL32.dll", 23, None),
    ];
    for (name, argument, want) in cases {
        assert_eq!(
            listed_import_ending(name, argument),
            want,
            "{name} ({argument})"
        );
    }
}

// ===========================================================================
// The stack-page log
// ===========================================================================

#[test]
fn the_stack_log_lists_each_stack_page_touched_in_order() {
    let code = [
        0x48, 0x89, 0xE0, // mov rax, rsp
        0x48, 0x2D, 0x00, 0x10, 0x00, 0x00, // sub rax, 1000h
        0x48, 0x85, 0x00, // test [rax], rax
        0x48, 0x2D, 0x00, 0x10, 0x00, 0x00, // sub rax, 1000h
        0x48, 0x85, 0x00, // test [rax], rax
        0xC3, // ret
    ];
    let (run, sandbox) = run64(&code);
    returned(&run);
    let sp = sandbox.start_top() - 8;
    let page = |at: u64| at & !(PAGE - 1);
    assert_eq!(
        run.stack_log,
        [
            StackAccess {
                page: page(sp - 0x1000),
                write: false
            },
            StackAccess {
                page: page(sp - 0x2000),
                write: false
            },
            StackAccess {
                page: page(sp),
                write: false
            },
        ]
    );
}

#[test]
fn the_stack_log_folds_repeats_and_tells_writes_from_reads() {
    // push rax; push rax; pop rax; pop rax; ret
    let (run, sandbox) = run64(&[0x50, 0x50, 0x58, 0x58, 0xC3]);
    returned(&run);
    let page = (sandbox.start_top() - 8) & !(PAGE - 1);
    assert_eq!(
        run.stack_log,
        [
            StackAccess { page, write: true },
            StackAccess { page, write: false },
        ]
    );
}

#[test]
fn an_access_off_the_stack_is_not_in_the_stack_log() {
    // mov rax, gs:[30h]; ret: a read of the thread block, then the return.
    let (run, sandbox) = run64(&read_gs(0x30));
    returned(&run);
    let page = (sandbox.start_top() - 8) & !(PAGE - 1);
    assert_eq!(run.stack_log, [StackAccess { page, write: false }]);
}

#[test]
fn an_x86_probe_is_logged_page_by_page_in_descending_order() {
    // The `_chkstk` shape: eax = 0x3000 bytes, probed a page at a time.
    let code = [
        0xB8, 0x00, 0x30, 0x00, 0x00, // mov eax, 3000h
        0x89, 0xE1, // mov ecx, esp
        0x81, 0xE9, 0x00, 0x10, 0x00, 0x00, // loop: sub ecx, 1000h
        0x85, 0x01, // test [ecx], eax
        0x2D, 0x00, 0x10, 0x00, 0x00, // sub eax, 1000h
        0x75, 0xF1, // jnz loop
        0xC3, // ret
    ];
    let (run, sandbox) = run32(&code);
    returned(&run);
    let sp = sandbox.start_top() - 4;
    let page = |at: u64| at & !(PAGE - 1);
    let pages: Vec<u64> = run.stack_log.iter().map(|a| a.page).collect();
    assert_eq!(
        pages,
        [
            page(sp - 0x1000),
            page(sp - 0x2000),
            page(sp - 0x3000),
            page(sp)
        ],
        "descending probes, then the return's read"
    );
}

// ===========================================================================
// The executed encodings
// ===========================================================================

fn encoding(code: Code, f2: bool, f3: bool, segment: bool) -> Encoding {
    Encoding {
        code,
        f2,
        f3,
        segment,
    }
}

#[test]
fn a_run_records_each_encoding_it_executed_once() {
    // nop; nop; ret
    let (run, _) = run64(&[0x90, 0x90, 0xC3]);
    returned(&run);
    let want: BTreeSet<Encoding> = [
        encoding(Code::Nopd, false, false, false),
        encoding(Code::Retnq, false, false, false),
    ]
    .into_iter()
    .collect();
    assert_eq!(run.encodings, want);
    let mut names: Vec<String> = run.encodings.iter().map(Encoding::name).collect();
    names.sort();
    assert_eq!(names, ["Nopd", "Retnq"]);
}

/// The record decodes each image instruction once however often the run
/// executes it: the work meter counts the decodes (review M-2, `visited`).
#[test]
fn an_instruction_executed_many_times_is_decoded_once() {
    let code = [
        0xB9, 0x64, 0x00, 0x00, 0x00, // mov ecx, 100
        0xFF, 0xC9, // loop: dec ecx
        0x75, 0xFC, // jnz loop
        0xC3, // ret
    ];
    let ((run, _), work) = crate::work_meter::measure(|| run64(&code));
    returned(&run);
    assert_eq!(run.steps, 1 + 2 * 100 + 1);
    assert_eq!(run.encodings.len(), 4);
    assert_eq!(work.decoded, 4, "one decode per distinct instruction");
}

#[test]
fn an_encoding_records_its_segment_f2_and_f3_prefixes() {
    // mov rax, gs:[30h]; xor ecx, ecx; rep stosb; bnd ret
    let mut code = read_gs(0x30);
    code.pop();
    code.extend_from_slice(&[0x31, 0xC9, 0xF3, 0xAA, 0xF2, 0xC3]);
    let (run, _) = run64(&code);
    returned(&run);
    for want in [
        encoding(Code::Mov_r64_rm64, false, false, true),
        encoding(Code::Stosb_m8_AL, false, true, false),
        encoding(Code::Retnq, true, false, false),
    ] {
        assert!(
            run.encodings.contains(&want),
            "{want:?} recorded: {:?}",
            run.encodings
        );
    }
    assert_eq!(
        Encoding::name(&encoding(Code::Retnq, true, false, false)),
        "Retnq"
    );
}

#[test]
fn the_sentinels_encodings_are_not_the_images() {
    // call rcx (a sentinel); ret
    let image = image(true, vec![0xFF, 0xD1, 0xC3], None);
    let sandbox = sandbox(&image, &[]);
    let sentinel = sandbox.sentinel(0).expect("sentinel 0");
    let run = run(
        &sandbox,
        &Spec {
            args: &[sentinel],
            ..spec(BASE64 + 0x1000)
        },
    );
    returned(&run);
    assert_eq!(run.calls, [0]);
    let codes: Vec<Code> = run.encodings.iter().map(|e| e.code).collect();
    assert!(
        !codes.contains(&Code::Mov_r32_imm32),
        "the sentinel's `mov eax, imm32` is the sandbox's, not the image's: {codes:?}"
    );
    assert!(codes.contains(&Code::Call_rm64), "{codes:?}");
}

// ===========================================================================
// Task R22 S0b: register inputs, the register snapshot, the stack's
// reservation, the stack writes and the transfers
// ===========================================================================

#[test]
fn a_run_states_its_registers_and_reports_every_one_at_the_end() {
    // lea rax, [rcx + rdx]; mov r11, rax; ret
    let code = [0x48, 0x8D, 0x04, 0x11, 0x49, 0x89, 0xC3, 0xC3];
    let image = image(true, code.to_vec(), None);
    let sandbox = sandbox(&image, &[]);
    let run = run(
        &sandbox,
        &Spec {
            args: &[1, 2],
            registers: &[(Register::RCX, 5), (Register::RDX, 7), (Register::R15, 9)],
            ..spec(BASE64 + 0x1000)
        },
    );
    returned(&run);
    // The registers are laid after the arguments, so they win.
    assert_eq!(run.registers[0], 12, "rax");
    assert_eq!(run.registers[1], 5, "rcx");
    assert_eq!(run.registers[2], 7, "rdx");
    assert_eq!(run.registers[11], 12, "r11");
    assert_eq!(run.registers[15], 9, "r15");
    assert_eq!(
        run.registers[4],
        sandbox.start_top(),
        "rsp after the return"
    );
}

#[test]
fn a_run_may_not_state_the_stack_pointer() {
    let image = image(true, vec![0xC3], None);
    let sandbox = sandbox(&image, &[]);
    for register in [Register::RSP, Register::ESP] {
        let refused = sandbox.run(
            &Spec {
                registers: &[(register, 0x1000)],
                ..spec(BASE64 + 0x1000)
            },
            &Checkpoint::never(),
        );
        assert!(
            matches!(refused, Err(SandboxError::Refused(_))),
            "{register:?}: {refused:?}"
        );
    }
}

#[test]
fn a_run_with_a_bias_starts_that_far_below() {
    // mov eax, esp; ret
    let image = image(false, vec![0x89, 0xE0, 0xC3], None);
    let sandbox = sandbox(&image, &[]);
    for bias in [0u64, 4, 8, 12] {
        let run = run(
            &sandbox,
            &Spec {
                sp_bias: bias,
                x87: None,
                ..spec(BASE32 + 0x1000)
            },
        );
        returned(&run);
        assert!(run.balanced, "{bias}");
        assert_eq!(
            run.rax & 0xFFFF_FFFF,
            (sandbox.start_top() - bias - 4) & 0xFFFF_FFFF,
            "{bias}"
        );
    }
    let refused = sandbox.run(
        &Spec {
            sp_bias: 0x10_0000,
            x87: None,
            ..spec(BASE32 + 0x1000)
        },
        &Checkpoint::never(),
    );
    assert!(
        matches!(refused, Err(SandboxError::Refused(_))),
        "{refused:?}"
    );
}

/// `mov rax, rsp; sub rax, imm32; mov [rax], al; ret`.
fn store_below(distance: u32) -> Vec<u8> {
    let mut code = vec![0x48, 0x89, 0xE0, 0x48, 0x2D];
    code.extend_from_slice(&distance.to_le_bytes());
    code.extend_from_slice(&[0x88, 0x00, 0xC3]);
    code
}

#[test]
fn the_stack_grows_on_demand_to_its_reservation_and_counts_each_page() {
    let (near, _) = run64(&store_below(0x100));
    returned(&near);
    // 1 MiB below: past the 64 KiB mapped when the run is laid.
    let (far, sandbox) = run64(&store_below(0x10_0000));
    returned(&far);
    assert_eq!(
        far.pages,
        near.pages + 1,
        "the far page is mapped and counted"
    );
    let at = sandbox.start_top() - 8 - 0x10_0000;
    assert!(
        far.stack_log.contains(&StackAccess {
            page: at & !(PAGE - 1),
            write: true
        }),
        "{:?}",
        far.stack_log
    );
    assert!(at >= sandbox.stack_floor() && at < sandbox.stack().0);
    // Below the reservation: a fault, not a page.
    let (below, sandbox) = run64(&store_below(0x20_0000));
    let Ending::Fault(why) = &below.ending else {
        panic!("a write below the stack's reservation faults: {below:?}");
    };
    assert!(why.contains("outside the image and the sandbox"), "{why}");
    assert!(sandbox.start_top() - 8 - 0x20_0000 < sandbox.stack_floor());
}

#[test]
fn the_reservation_is_two_mib() {
    let image = image(true, vec![0xC3], None);
    let sandbox = sandbox(&image, &[]);
    let (bottom, top) = sandbox.stack();
    assert_eq!(top - bottom, 0x1_0000, "64 KiB mapped when laid");
    assert_eq!(top - sandbox.stack_floor(), 0x20_0000, "2 MiB reserved");
}

#[test]
fn the_stack_writes_span_from_the_lowest_to_the_end_of_the_highest() {
    // push rax; push rcx; pop rcx; pop rax; ret
    let (run, sandbox) = run64(&[0x50, 0x51, 0x59, 0x58, 0xC3]);
    returned(&run);
    let sp = sandbox.start_top() - 8;
    assert_eq!(run.stack_write_span, Some((sp - 16, sp)));
    let (none, _) = run64(&[0xC3]);
    assert_eq!(none.stack_write_span, None);
    // mov [rsp + 8], rcx; ret: a write above the return address (the
    // caller's home area) ends the span above the entry's stack pointer.
    let (above, sandbox) = run64(&[0x48, 0x89, 0x4C, 0x24, 0x08, 0xC3]);
    returned(&above);
    let sp = sandbox.start_top() - 8;
    assert_eq!(above.stack_write_span, Some((sp + 8, sp + 16)));
}

#[test]
fn the_span_covers_every_write_of_a_long_run() {
    // mov ecx, 300; loop: push rax; dec ecx; jnz loop; add rsp, 300*8; ret
    let mut code = vec![0xB9];
    code.extend_from_slice(&300u32.to_le_bytes());
    code.extend_from_slice(&[0x50, 0xFF, 0xC9, 0x75, 0xFB, 0x48, 0x81, 0xC4]);
    code.extend_from_slice(&(300u32 * 8).to_le_bytes());
    code.push(0xC3);
    let (run, sandbox) = run64(&code);
    returned(&run);
    let sp = sandbox.start_top() - 8;
    assert_eq!(run.stack_write_span, Some((sp - 300 * 8, sp)));
}

#[test]
fn the_unconditional_transfers_are_kept_in_order() {
    // 0x1000: jmp 0x1010
    // 0x1010: call 0x1020; ret
    // 0x1020: jz 0x1024 (taken or not, conditional: not a transfer); ret
    let mut code = vec![0xCCu8; 0x30];
    code[0] = 0xEB;
    code[1] = 0x0E;
    code[0x10] = 0xE8;
    code[0x11..0x15].copy_from_slice(&rel(0x1020, 0x1015));
    code[0x15] = 0xC3;
    code[0x20] = 0x74;
    code[0x21] = 0x00;
    code[0x22] = 0xC3;
    let (run, _) = run64(&code);
    returned(&run);
    assert_eq!(
        run.transfers,
        [
            (BASE64 + 0x1000, BASE64 + 0x1010),
            (BASE64 + 0x1010, BASE64 + 0x1020)
        ]
    );
    // The call came back to 0x1015; the jmp has no return address.
    assert_eq!(run.resumed, [BASE64 + 0x1010]);
}

#[test]
fn a_call_whose_callee_never_comes_back_is_not_resumed() {
    // 0x1000: call 0x1010; ret
    // 0x1010: int 29h (the run ends inside the callee)
    let mut code = vec![0xCCu8; 0x20];
    code[0] = 0xE8;
    code[1..5].copy_from_slice(&rel(0x1010, 0x1005));
    code[5] = 0xC3;
    code[0x10] = 0xCD;
    code[0x11] = 0x29;
    let (run, _) = run64(&code);
    assert!(
        matches!(run.ending, Ending::Interrupt { vector: 0x29, .. }),
        "{run:?}"
    );
    assert_eq!(run.transfers, [(BASE64 + 0x1000, BASE64 + 0x1010)]);
    assert!(run.resumed.is_empty(), "{:?}", run.resumed);
}
