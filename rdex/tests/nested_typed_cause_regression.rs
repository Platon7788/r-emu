//! Deterministic public regressions for nested error causes and next-call recovery.
use rdex::execution_controller::GuestCallFailed;
use rdex::winapi::{NoModel, ShimAbi, UnhandledException};
use rdex::{
    BudgetResource, EmulatorError, FunctionExecutor, PeProcess, ProcessArchitecture, ProcessTrait,
};
use remu64::memory::MemoryTrait;
use remu64::{EngineMode, Register};
const BASE: u64 = 0x1_4000_0000;
const ENTRY: u32 = 0x1000;
const HANDLER: u32 = 0x1080;
const POSITIVE: u32 = 0x1180;
const DATA: u32 = 0x2000;
const HANDLE: u32 = DATA;
const ENTRIES: u32 = DATA + 8;
const BP: u32 = DATA + 12;
const AV: u32 = DATA + 16;
const REMOVED: u32 = DATA + 20;
const MAIN_AFTER: u32 = DATA + 24;
const TARGET_AFTER: u32 = DATA + 25;
const TARGET_ENTERED: u32 = DATA + 28;
const POSITIVE_MARKER: u32 = DATA + 32;
const POSITIVE_ENTRY_SP: u32 = DATA + 40;
const HOLE: u32 = 0x30_0000;
const IAT_ADD: u32 = 0x20e0;
const IAT_REMOVE: u32 = 0x20e8;
const IAT_MISSING: u32 = 0x2110;
const MISSING: &str = "PublicConsumerMissingModel443";
const LIBRARY: &str = "fixture-model.dll";
const CASES: [(&str, Case); 4] = [
    ("direct-femms.bin", Case::Direct),
    ("nested-femms.bin", Case::Femms),
    ("nested-read-hole.bin", Case::ReadHole),
    ("nested-missing.bin", Case::Missing),
];
#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Direct,
    Femms,
    ReadHole,
    Missing,
}
impl Case {
    fn name(self) -> &'static str {
        match self {
            Self::Direct => "E.U.top",
            Self::Femms => "N.U.VEH",
            Self::ReadHole => "N.F.VEH",
            Self::Missing => "N.M.VEH",
        }
    }
}
fn put16(b: &mut [u8], at: usize, n: u16) {
    b[at..at + 2].copy_from_slice(&n.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, n: u32) {
    b[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, n: u64) {
    b[at..at + 8].copy_from_slice(&n.to_le_bytes());
}
fn raw(rva: u32) -> usize {
    match rva {
        0x1000..=0x11ff => 0x400 + (rva - 0x1000) as usize,
        0x2000..=0x21ff => 0x600 + (rva - 0x2000) as usize,
        _ => panic!("fixture-owned RVA outside sections"),
    }
}
fn string_at(b: &mut [u8], rva: u32, text: &str) {
    let at = raw(rva);
    b[at..at + text.len()].copy_from_slice(text.as_bytes());
    b[at + text.len()] = 0;
}
// Existing sealed consumer's two-section x64 PE shape, specialized to x64.
fn pe_header() -> Vec<u8> {
    let mut b = vec![0; 0x800];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let c = 0x84;
    let o = 0x98;
    put16(&mut b, c, 0x8664);
    put16(&mut b, c + 2, 2);
    put16(&mut b, c + 16, 0xf0);
    put16(&mut b, c + 18, 0x23);
    put16(&mut b, o, 0x20b);
    put32(&mut b, o + 4, 0x200);
    put32(&mut b, o + 8, 0x200);
    put32(&mut b, o + 16, ENTRY);
    put32(&mut b, o + 20, 0x1000);
    put64(&mut b, o + 24, BASE);
    put32(&mut b, o + 32, 0x1000);
    put32(&mut b, o + 36, 0x200);
    put16(&mut b, o + 40, 6);
    put16(&mut b, o + 48, 6);
    put32(&mut b, o + 56, 0x3000);
    put32(&mut b, o + 60, 0x400);
    put16(&mut b, o + 68, 3);
    put64(&mut b, o + 72, 0x10_0000);
    put64(&mut b, o + 80, 0x1000);
    put64(&mut b, o + 88, 0x10_0000);
    put64(&mut b, o + 96, 0x1000);
    put32(&mut b, o + 108, 16);
    for (i, name, rva, raw_at, rights) in [
        (0, b".text".as_slice(), 0x1000, 0x400, 0x6000_0020),
        (1, b".data".as_slice(), 0x2000, 0x600, 0xc000_0040),
    ] {
        let s = o + 0xf0 + i * 40;
        b[s..s + name.len()].copy_from_slice(name);
        put32(&mut b, s + 8, 0x200);
        put32(&mut b, s + 12, rva);
        put32(&mut b, s + 16, 0x200);
        put32(&mut b, s + 20, raw_at);
        put32(&mut b, s + 36, rights);
    }
    b[0x400..0x600].fill(0x90);
    // Three descriptors (including null), real ILTs/IATs and hint/name strings.
    put32(&mut b, o + 112 + 8, 0x2080);
    put32(&mut b, o + 112 + 12, 60);
    for (desc, ilt, iat, library) in [
        (0x2080, 0x20c0, IAT_ADD, 0x2120),
        (0x2094, 0x2100, IAT_MISSING, 0x2130),
    ] {
        put32(&mut b, raw(desc), ilt);
        put32(&mut b, raw(desc + 12), library);
        put32(&mut b, raw(desc + 16), iat);
    }
    for (ilt, iat, name) in [
        (0x20c0, IAT_ADD, 0x2150),
        (0x20c8, IAT_REMOVE, 0x2190),
        (0x2100, IAT_MISSING, 0x21c0),
    ] {
        put64(&mut b, raw(ilt), name);
        put64(&mut b, raw(iat), name);
    }
    string_at(&mut b, 0x2120, "kernel32.dll");
    string_at(&mut b, 0x2130, LIBRARY);
    string_at(&mut b, 0x2152, "AddVectoredExceptionHandler");
    string_at(&mut b, 0x2192, "RemoveVectoredExceptionHandler");
    string_at(&mut b, 0x21c2, MISSING);
    b
}
// Tiny fixture-owned rel32 encoder. No assembler crate, private include or decoder.
struct Code {
    rva: u32,
    b: Vec<u8>,
}
impl Code {
    fn new(rva: u32) -> Self {
        Self { rva, b: Vec::new() }
    }
    fn op(&mut self, b: &[u8]) {
        self.b.extend_from_slice(b);
    }
    fn rip(&mut self, prefix: &[u8], target: u32, suffix: &[u8]) {
        let next =
            self.rva as i64 + self.b.len() as i64 + prefix.len() as i64 + 4 + suffix.len() as i64;
        let d = i32::try_from(target as i64 - next).expect("fixture rel32 fits");
        self.op(prefix);
        self.op(&d.to_le_bytes());
        self.op(suffix);
    }
    fn jne(&mut self) -> usize {
        self.op(&[0x0f, 0x85]);
        let at = self.b.len();
        self.op(&[0; 4]);
        at
    }
    fn bind(&mut self, at: usize) {
        let d = i32::try_from(self.b.len() as i64 - (at + 4) as i64).expect("fixture branch fits");
        self.b[at..at + 4].copy_from_slice(&d.to_le_bytes());
    }
    fn install(&self, b: &mut [u8], end: u32) {
        assert!(self.rva + self.b.len() as u32 <= end);
        let at = raw(self.rva);
        b[at..at + self.b.len()].copy_from_slice(&self.b);
    }
}
fn fixture(case: Case) -> Vec<u8> {
    make_fixture(case, false, 0)
}
const FUEL_TICKS: u32 = DATA + 52;
/// Independent trip bound: a broken policy fails the test rather than hanging.
fn fuel_loop(h: &mut Code) {
    h.op(&[0xb9, 0, 1, 0, 0]); // ecx=256
    h.rip(&[0xff, 0x05], FUEL_TICKS, &[]); // increment observer
    h.op(&[0xff, 0xc9, 0x75, 0xf6]); // dec ecx; jnz back to increment
}
fn make_fixture(case: Case, fuel: bool, outer_padding: usize) -> Vec<u8> {
    let mut emit = fuel_loop;
    fixture_with_handler(
        case,
        outer_padding,
        if fuel { Some(&mut emit) } else { None },
    )
}
fn fixture_with_handler(
    case: Case,
    outer_padding: usize,
    mut body: Option<&mut dyn FnMut(&mut Code)>,
) -> Vec<u8> {
    let mut b = pe_header();
    let mut main = Code::new(ENTRY);
    for _ in 0..outer_padding {
        main.op(&[0x90]);
    }
    if case == Case::Direct {
        main.op(&[0x0f, 0x0e, 0xc3]);
    } else {
        main.op(&[0x48, 0x83, 0xec, 0x28, 0xb9, 1, 0, 0, 0]); // aligned home space; First=1
        main.rip(&[0x48, 0x8d, 0x15], HANDLER, &[]); // RDX=handler
        main.rip(&[0xff, 0x15], IAT_ADD, &[]);
        main.rip(&[0x48, 0x89, 0x05], HANDLE, &[]); // save real emulated handle
        main.op(&[0x48, 0x83, 0xc4, 0x28, 0xcc]); // restore frame; breakpoint
        main.rip(&[0xc6, 0x05], MAIN_AFTER, &[0x7e]);
        main.op(&[0xb8, 42, 0, 0, 0, 0xc3]);
    }
    main.install(&mut b, HANDLER);
    if case != Case::Direct {
        let mut h = Code::new(HANDLER);
        h.op(&[0x48, 0x8b, 0x01, 0x8b, 0x00]); // read EXCEPTION_POINTERS->ExceptionRecord->ExceptionCode FIRST
        h.rip(&[0xff, 0x05], ENTRIES, &[]);
        h.op(&[0x3d, 0x03, 0, 0, 0x80]);
        let non_bp = h.jne();
        h.rip(&[0xff, 0x05], BP, &[]);
        // Remove ONCE on BP branch only. This marks a running entry removed;
        // it DOES NOT prevent one inner AV reentry. Never double-remove.
        h.op(&[0x48, 0x83, 0xec, 0x28]);
        h.rip(&[0x48, 0x8b, 0x0d], HANDLE, &[]);
        h.rip(&[0xff, 0x15], IAT_REMOVE, &[]);
        h.rip(&[0x89, 0x05], REMOVED, &[]);
        h.op(&[0x48, 0x83, 0xc4, 0x28]);
        h.rip(&[0xc7, 0x05], TARGET_ENTERED, &1u32.to_le_bytes());
        match case {
            Case::Femms => match body.as_mut() {
                Some(write) => write(&mut h),
                None => h.op(&[0x0f, 0x0e]),
            },
            Case::ReadHole => {
                h.op(&[0xb8]);
                h.op(&HOLE.to_le_bytes());
                h.op(&[0x48, 0x8b, 0x00]);
            }
            Case::Missing => {
                h.op(&[0x48, 0x83, 0xec, 0x28]);
                h.rip(&[0xff, 0x15], IAT_MISSING, &[]);
                h.op(&[0x48, 0x83, 0xc4, 0x28]);
            }
            Case::Direct => unreachable!(),
        }
        h.rip(&[0xc6, 0x05], TARGET_AFTER, &[0x7e]);
        h.op(&[0x31, 0xc0, 0xc3]);
        h.bind(non_bp);
        h.op(&[0x3d, 0x05, 0, 0, 0xc0]);
        let not_av = h.jne();
        h.rip(&[0xff, 0x05], AV, &[]);
        if case == Case::ReadHole
            && let Some(write) = body
        {
            write(&mut h);
        }
        h.bind(not_av);
        h.op(&[0x31, 0xc0, 0xc3]); // CONTINUE_SEARCH; NO remove or target op
        h.install(&mut b, POSITIVE);
    }
    let mut p = Code::new(POSITIVE);
    p.rip(&[0x48, 0x89, 0x25], POSITIVE_ENTRY_SP, &[]);
    p.rip(
        &[0xc7, 0x05],
        POSITIVE_MARKER,
        &0x4e45_5743u32.to_le_bytes(),
    );
    p.op(&[0xb8, 42, 0, 0, 0, 0xc3]);
    p.install(&mut b, 0x1200);
    b
}

const LEGACY_TEXTS: &str = r#"{"E.U.top":"Emulation error: Unsupported instruction: Femms","N.U.VEH":"Emulation error: Hook error: the vectored exception handler at 0x140001080 (guest-call depth 1) failed: Unsupported instruction: Femms","N.F.VEH":"Emulation error: Hook error: nested exception at guest-call depth 1: the vectored exception handler at 0x140001080 raised STATUS_ACCESS_VIOLATION (0xc0000005) at 0x1400010c6, flags 0x0, 2 parameter(s) [0x0, 0x300000] while dispatching STATUS_BREAKPOINT (0x80000003) at 0x140001021, flags 0x0, 1 parameter(s) [0x0]; nothing in that run handled it: unhandled exception STATUS_ACCESS_VIOLATION (0xc0000005) at 0x1400010c6, flags 0x0, 2 parameter(s) [0x0, 0x300000]: no vectored handler, frame handler or unhandled-exception filter took it; 1 frame(s) walked at guest-call depth 1; the walk reached the run's return sentinel 0xffff800000010010, where the thread's stack ends here\n  frame 0: pc 0x1400010c6, rsp 0x6fffffffe8d8, leaf\nOriginal error: Memory not mapped for 8-byte read at address: 0x300000","N.M.VEH":"Emulation error: Hook error: the vectored exception handler at 0x140001080 (guest-call depth 1) failed: Hook error: unimplemented Windows API `PublicConsumerMissingModel443` called at 0x6fffffffe8a8: the import was declared so the guest could resolve it, but this environment has no handler for it"}"#;

fn source_image(process: &PeProcess) -> Vec<u8> {
    let memory = process.create_memory().expect("fixture source backing");
    let mut code = vec![0; 0x200];
    let mut data = vec![0; 0x200];
    memory.read(BASE + 0x1000, &mut code).expect("source code");
    memory
        .read(BASE + DATA as u64, &mut data)
        .expect("source data");
    code.extend(data);
    code
}
fn word(x: &FunctionExecutor<'_>, rva: u32) -> u32 {
    x.vm_context
        .engine
        .memory
        .read_u32(BASE + rva as u64)
        .expect("fixture marker")
}
fn selected_controls(x: &FunctionExecutor<'_>) {
    let env = x.environment.as_ref().expect("installed environment");
    assert!(env.is_installed());
    assert_eq!(env.state().exceptions.depth(), 0);
    assert!(!env.state().exceptions.has_pending_landing());
    assert_eq!(env.state().exceptions.vectored_len(), 0);
    assert!(!x.is_zero_fill_enabled());
    assert!(!x.vm_context.engine.memory.is_mapped(HOLE as u64));
}
fn run_case(case: Case) {
    let name = CASES
        .iter()
        .find(|(_, value)| *value == case)
        .expect("named fixture")
        .0;
    let bytes = fixture(case);
    assert_eq!(bytes.len(), 2048);
    let process = PeProcess::from_bytes(name, &bytes).expect("deterministic PE32+");
    assert_eq!(process.get_architecture(), ProcessArchitecture::X64);
    let pristine = source_image(&process);
    let mut x = FunctionExecutor::new(&process).expect("fixture executor");
    x.enable_tracing(false);
    assert_eq!(x.vm_context.engine.mode(), EngineMode::Mode64);
    x.install_windows_environment()
        .expect("Windows environment");
    let imports = x.bind_pe_imports(process.image()).expect("fixture imports");
    assert_eq!(imports.len(), 3);
    let error = x
        .execute_function(BASE + ENTRY as u64, vec![])
        .expect_err("real target must fail");
    let expected_texts: serde_json::Value =
        serde_json::from_str(LEGACY_TEXTS).expect("pinned public texts");
    let expected = expected_texts[case.name()].as_str().expect("case text");
    assert_eq!(error.to_string(), expected);
    selected_controls(&x);
    let nested = case != Case::Direct;
    let av = u32::from(case == Case::ReadHole);
    assert_eq!(word(&x, ENTRIES), if nested { 1 + av } else { 0 });
    assert_eq!(word(&x, BP), u32::from(nested));
    assert_eq!(word(&x, AV), av);
    assert_eq!(word(&x, REMOVED), u32::from(nested));
    assert_eq!(word(&x, TARGET_ENTERED), u32::from(nested));
    assert_eq!(word(&x, POSITIVE_MARKER), 0);
    assert_eq!(
        x.vm_context
            .engine
            .memory
            .read_u8(BASE + MAIN_AFTER as u64)
            .expect("main marker"),
        0
    );
    assert_eq!(
        x.vm_context
            .engine
            .memory
            .read_u8(BASE + TARGET_AFTER as u64)
            .expect("target marker"),
        0
    );
    assert_eq!(source_image(&process), pristine);
    x.reset_call_stack();
    x.execute_function(BASE + POSITIVE as u64, vec![])
        .expect("same-executor new call");
    assert_eq!(x.get_return_value(), 42);
    let entry = x
        .vm_context
        .engine
        .memory
        .read_u64(BASE + POSITIVE_ENTRY_SP as u64)
        .expect("guest-captured entry SP");
    assert_eq!(x.vm_context.engine.reg_read(Register::RSP), entry + 8);
    assert_eq!(
        x.vm_context.engine.reg_read(Register::RIP),
        x.vm_context.layout.return_sentinel()
    );
    assert!(!x.vm_context.engine.stop_requested());
    assert_eq!(word(&x, POSITIVE_MARKER), 0x4e45_5743);
    assert_eq!(word(&x, ENTRIES), if nested { 1 + av } else { 0 });
    assert_eq!(word(&x, BP), u32::from(nested));
    assert_eq!(word(&x, AV), av);
    selected_controls(&x);
    assert_eq!(source_image(&process), pristine);
    // Error ownership must survive the selected cleanup and next call too.
    assert_eq!(error.to_string(), expected);
    match case {
        Case::Direct | Case::Femms => {
            assert!(
                matches!(error.downcast_ref::<EmulatorError>(), Some(EmulatorError::UnsupportedInstruction(n)) if n == "Femms"),
                "original unsupported type lost: {error:?}"
            );
            assert!(error.chain().any(|e| matches!(e.downcast_ref::<EmulatorError>(), Some(EmulatorError::UnsupportedInstruction(n)) if n == "Femms")));
        }
        Case::ReadHole => {
            let u = error
                .downcast_ref::<UnhandledException>()
                .expect("original typed nested exception");
            assert_eq!(u.record.code, 0xc0000005);
            assert_eq!(u.record.flags, 0);
            assert_eq!(u.record.address, BASE + 0x10c6);
            assert_eq!(u.record.information, [0, HOLE as u64]);
            assert_eq!(u.record.chained, 0);
            assert_eq!(u.depth, 1);
            assert_eq!(u.frames.len(), 1);
            assert!(!u.ending.is_empty());
            assert_eq!(
                u.engine_error.as_deref(),
                Some("Memory not mapped for 8-byte read at address: 0x300000")
            );
            assert!(
                error
                    .chain()
                    .any(|e| e.downcast_ref::<UnhandledException>().is_some())
            );
        }
        Case::Missing => {
            let missing = error
                .downcast_ref::<GuestCallFailed>()
                .expect("typed NoModel")
                .no_model();
            assert_eq!(missing.name, MISSING);
            assert_eq!(missing.libraries.len(), 1);
            assert_eq!(missing.libraries[0], LIBRARY);
            assert!(error.chain().any(|e| e.downcast_ref::<NoModel>().is_some()));
        }
    }
}
#[test]
fn direct_femms_keeps_its_type_after_a_new_call() {
    run_case(Case::Direct);
}
#[test]
fn nested_femms_keeps_its_type_after_a_new_call() {
    run_case(Case::Femms);
}
#[test]
fn nested_access_violation_keeps_its_record_after_a_new_call() {
    run_case(Case::ReadHole);
}
#[test]
fn nested_missing_model_keeps_its_type_after_a_new_call() {
    run_case(Case::Missing);
}

// Synthetic shim errors test forwarding, not budget spending or enforcement.
fn run_budget_case(nested: bool) {
    for resource in [
        BudgetResource::Instructions,
        BudgetResource::WallTime,
        BudgetResource::Calls,
        BudgetResource::HostMemory,
    ] {
        let mut bytes = fixture(if nested { Case::Missing } else { Case::Direct });
        if !nested {
            let mut entry = Code::new(ENTRY);
            entry.op(&[0x48, 0x83, 0xec, 0x28]);
            entry.rip(&[0xff, 0x15], IAT_MISSING, &[]);
            entry.op(&[0x48, 0x83, 0xc4, 0x28, 0xc3]);
            entry.install(&mut bytes, HANDLER);
        }
        let process = PeProcess::from_bytes("synthetic-budget.bin", &bytes)
            .expect("deterministic budget forwarding PE32+");
        let pristine = source_image(&process);
        let mut x = FunctionExecutor::new(&process).expect("fixture executor");
        x.enable_tracing(false);
        x.install_windows_environment()
            .expect("Windows environment");
        x.environment
            .as_mut()
            .expect("installed environment")
            .register(MISSING, ShimAbi::X64Only, move |_| {
                Err(EmulatorError::BudgetExhausted {
                    resource,
                    limit: 59,
                    spent: 61,
                })
            })
            .expect("synthetic refusal shim");
        assert_eq!(
            x.bind_pe_imports(process.image())
                .expect("fixture imports")
                .len(),
            3
        );
        let error = x
            .execute_function(BASE + ENTRY as u64, vec![])
            .expect_err("synthetic budget refusal must not be treated as success");
        let expected = format!(
            "Emulation error: {}",
            EmulatorError::BudgetExhausted {
                resource,
                limit: 59,
                spent: 61
            }
        );
        assert_eq!(error.to_string(), expected);
        selected_controls(&x);
        assert_eq!(word(&x, ENTRIES), u32::from(nested));
        assert_eq!(word(&x, BP), u32::from(nested));
        assert_eq!(word(&x, AV), 0);
        assert_eq!(word(&x, REMOVED), u32::from(nested));
        assert_eq!(word(&x, TARGET_ENTERED), u32::from(nested));
        assert_eq!(word(&x, POSITIVE_MARKER), 0);
        for marker in [MAIN_AFTER, TARGET_AFTER] {
            assert_eq!(
                x.vm_context
                    .engine
                    .memory
                    .read_u8(BASE + marker as u64)
                    .unwrap(),
                0
            );
        }
        x.reset_call_stack();
        let discarded = resource == BudgetResource::HostMemory;
        assert_eq!(x.requires_discard(), discarded);
        if discarded {
            // An opaque shim may already have observed or performed effects.
            // Resetting the stack must not make this worker executable again.
            let retry = x
                .execute_function(BASE + POSITIVE as u64, vec![])
                .unwrap_err();
            assert!(matches!(
                retry.downcast_ref::<EmulatorError>(),
                Some(EmulatorError::InvalidArgument(_))
            ));
            assert_eq!(word(&x, POSITIVE_MARKER), 0);
            x = FunctionExecutor::new(&process).unwrap();
            x.enable_tracing(false);
            x.install_windows_environment().unwrap();
            x.bind_pe_imports(process.image()).unwrap();
        }
        x.execute_function(BASE + POSITIVE as u64, vec![])
            .expect("new call on an intact worker after synthetic refusal");
        assert_eq!(x.get_return_value(), 42);
        let entry_sp = x
            .vm_context
            .engine
            .memory
            .read_u64(BASE + POSITIVE_ENTRY_SP as u64)
            .unwrap();
        assert_eq!(x.vm_context.engine.reg_read(Register::RSP), entry_sp + 8);
        assert_eq!(
            x.vm_context.engine.reg_read(Register::RIP),
            x.vm_context.layout.return_sentinel()
        );
        assert!(!x.vm_context.engine.stop_requested());
        assert_eq!(word(&x, POSITIVE_MARKER), 0x4e45_5743);
        assert_eq!(word(&x, ENTRIES), u32::from(nested && !discarded));
        selected_controls(&x);
        assert_eq!(source_image(&process), pristine);
        assert_eq!(error.to_string(), expected);
        assert!(
            matches!(
                error.downcast_ref::<EmulatorError>(),
                Some(EmulatorError::BudgetExhausted { resource: r, limit: 59, spent: 61 }) if *r == resource
            ),
            "original synthetic refusal lost: {error:?}"
        );
        assert!(error.chain().any(|source| matches!(
            source.downcast_ref::<EmulatorError>(),
            Some(EmulatorError::BudgetExhausted { resource: r, limit: 59, spent: 61 }) if *r == resource
        )));
    }
}

#[test]
fn direct_synthetic_budget_keeps_every_resource_and_recovers() {
    run_budget_case(false);
}

#[test]
fn nested_synthetic_budget_keeps_every_resource_and_recovers() {
    run_budget_case(true);
}

#[test]
fn actual_nested_handlers_share_one_absolute_instruction_budget() {
    const N: u64 = 160;
    for (case, depth) in [(Case::Femms, 1), (Case::ReadHole, 2)] {
        let run = |padding: usize| {
            let process = PeProcess::from_bytes(
                "authored-nested-budget.bin",
                &make_fixture(case, true, padding),
            )
            .unwrap();
            let mut x = FunctionExecutor::new(&process).unwrap();
            x.enable_tracing(false);
            x.install_windows_environment().unwrap();
            x.bind_pe_imports(process.image()).unwrap();
            assert_eq!(x.budget(), rdex::Budget::default());
            x.set_budget(rdex::Budget {
                instructions: Some(N),
                ..Default::default()
            })
            .unwrap();
            let e = x.execute_function(BASE + ENTRY as u64, vec![]).unwrap_err();
            assert!(
                matches!(
                    e.downcast_ref::<EmulatorError>(),
                    Some(EmulatorError::BudgetExhausted {
                        resource: BudgetResource::Instructions,
                        limit: N,
                        spent: N
                    })
                ),
                "{e:#}"
            );
            assert_eq!(x.budget_spent().unwrap().instructions, N);
            assert_eq!(word(&x, ENTRIES), depth);
            assert_eq!(word(&x, BP), 1);
            assert_eq!(word(&x, AV), depth - 1);
            assert_eq!(word(&x, TARGET_ENTERED), 1);
            assert!(!x.requires_discard());
            selected_controls(&x);
            let ticks = word(&x, FUEL_TICKS);
            assert!((1..256).contains(&ticks));
            ticks
        };
        // Twelve extra OUTER retirements must buy four fewer three-instruction
        // iterations INSIDE the handler, at either nesting depth. A per-child
        // counter could report exactly N yet fail this independent guest witness.
        assert_eq!(run(0), run(12) + 4, "nesting depth {depth}");
    }
}

#[test]
fn checked_mxcsr_preserves_the_actual_refusing_handler_boundary() {
    const CONTROL: u32 = DATA + 60;
    for (case, depth) in [(Case::Femms, 1), (Case::ReadHole, 2)] {
        let mut next = 0;
        let mut bytes = fixture_with_handler(
            case,
            0,
            Some(&mut |h: &mut Code| {
                h.rip(&[0x0f, 0xae, 0x15], CONTROL, &[]); // LDMXCSR [RIP+disp32]
                next = BASE + u64::from(h.rva) + h.b.len() as u64;
                h.rip(&[0xff, 0x05], FUEL_TICKS, &[]); // must not execute
            }),
        );
        put32(&mut bytes, raw(CONTROL), 0x1f00);
        let pe = PeProcess::from_bytes("handler-profile.bin", &bytes).unwrap();
        let mut x = FunctionExecutor::new(&pe).unwrap();
        x.enable_tracing(false);
        x.install_windows_environment().unwrap();
        x.bind_pe_imports(pe.image()).unwrap();
        x.set_require_masked_simd(true);
        let err = x
            .execute_function(BASE + u64::from(ENTRY), vec![])
            .unwrap_err();
        assert!(
            matches!(err.downcast_ref::<rdex::MaskedSimdRunError>(),Some(rdex::MaskedSimdRunError::Unmasked{rip,mxcsr:0x1f00}) if *rip==next),
            "{err:#}"
        );
        assert_eq!(
            (
                word(&x, ENTRIES),
                word(&x, BP),
                word(&x, AV),
                word(&x, FUEL_TICKS)
            ),
            (depth, 1, depth - 1, 0)
        );
        selected_controls(&x);
        x.reset_call_stack();
        x.vm_context.engine.cpu.mxcsr = 0x1f80;
        x.execute_function(BASE + u64::from(POSITIVE), vec![])
            .unwrap();
        assert_eq!(x.get_return_value(), 42);
    }
}
