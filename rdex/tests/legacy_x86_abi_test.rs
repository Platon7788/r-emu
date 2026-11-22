#![forbid(unsafe_code)]
// Fixed behavioral fixture: catches cross-bitness marshalling, pre-admission
// mutation, zero-argument alignment/stack drift, stale return metadata and
// accidental broadening of the two explicit-only return shapes.
use anyhow::{Result, bail};
use rdex::fastcall::{ArgumentType, ReturnKind};
use rdex::process_trait::{ModuleInfo, ProcessArchitecture, ProcessTrait, VmMemory};
use rdex::win32_call::{Abi, Win32Argument};
use rdex::{AddressSpaceLayout, FName, FString, FunctionExecutor};
use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{Permission, Register};
use std::sync::Arc;

const CODE: u64 = 0x4000;
const MARKER: u32 = 0x1357_9bdf;
const STACK: u64 = CODE + 0x20;
const RET: u64 = CODE + 0x40;
const BAD_POP: u64 = CODE + 0x60;
const HIDDEN: u64 = CODE + 0x80;
const PAIR: u64 = CODE + 0xa0;
const FPU: u64 = CODE + 0xc0;
struct Process(ProcessArchitecture);
impl ProcessTrait for Process {
    fn get_module_by_name(&self, _: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        vec![]
    }
    fn find_module_for_address(&self, _: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> Result<VmMemory> {
        let mut m = OwnedMemory::new();
        m.map(CODE, 0x1000, Permission::ALL)?;
        // mov eax,[esp+4]; ret, or Win64 mov rax,rcx; ret.
        let argument: &[u8] = if self.0 == ProcessArchitecture::X86 {
            &[0x8b, 0x44, 0x24, 0x04, 0xc3]
        } else {
            &[0x48, 0x89, 0xc8, 0xc3]
        };
        m.write_code(CODE, argument)?;
        m.write_code(STACK, &[0x89, 0xe0, 0xc3])?; // mov eax,esp; ret
        m.write_code(RET, &[0xb8, 0xdf, 0x9b, 0x57, 0x13, 0xc3])?;
        m.write_code(BAD_POP, &[0xc2, 0x04, 0x00])?; // ret 4, invalid with no args
        let hidden: &[u8] = if self.0 == ProcessArchitecture::X86 {
            &[
                0x8b, 0x44, 0x24, 0x04, 0xc7, 0x00, 0xdf, 0x9b, 0x57, 0x13, 0xc3,
            ]
        } else {
            &[0x48, 0x89, 0xc8, 0xc7, 0x00, 0xdf, 0x9b, 0x57, 0x13, 0xc3]
        };
        m.write_code(HIDDEN, hidden)?;
        m.write_code(
            PAIR,
            &[
                0xb8, 0xdf, 0x9b, 0x57, 0x13, 0xba, 0xe0, 0xac, 0x68, 0x24, 0xc3,
            ],
        )?;
        m.write_code(FPU, &[0xd9, 0xe8, 0xc3])?; // fld1; ret
        Ok(Arc::new(m))
    }
    fn get_teb_address(&self) -> Result<u64> {
        Ok(AddressSpaceLayout::for_architecture(self.0)?.teb().base)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        self.0
    }
    fn captured_ranges(&self) -> Vec<(u64, u64)> {
        vec![(CODE, CODE + 0x1000)]
    }
}
static P32: Process = Process(ProcessArchitecture::X86);
static P64: Process = Process(ProcessArchitecture::X64);

#[derive(Debug, PartialEq)]
struct State {
    registers: Vec<u64>,
    stack: Vec<u8>,
    slot: Option<u64>,
    result: String,
    strings: String,
    traced: usize,
    xmm: Vec<u128>,
}
fn state(e: &mut FunctionExecutor<'_>) -> Result<State> {
    let registers = [
        Register::RIP,
        Register::RSP,
        Register::RAX,
        Register::RCX,
        Register::RDX,
        Register::R8,
        Register::R9,
    ]
    .map(|r| e.vm_context.engine.reg_read(r))
    .to_vec();
    let sp = e.vm_context.engine.reg_read(Register::RSP);
    // Fixed window, not a window relative to each call's changed SP.
    let top = e.stack_base - 0x1000;
    let mut stack = vec![0; 512];
    e.vm_context.engine.memory.read(top - 512, &mut stack)?;
    assert!(sp <= top);
    Ok(State {
        registers,
        stack,
        slot: e.return_slot(),
        result: format!("{:?}", e.read_return_struct()),
        strings: format!("{:?}", e.read_fstring_outputs()),
        traced: e.get_instruction_count(),
        xmm: [
            Register::XMM0,
            Register::XMM1,
            Register::XMM2,
            Register::XMM3,
        ]
        .into_iter()
        .map(|r| e.vm_context.engine.xmm_read(r))
        .collect(),
    })
}
fn seeded32() -> Result<FunctionExecutor<'static>> {
    let mut e = FunctionExecutor::new(&P32)?;
    let r = e.execute_win32_function(
        HIDDEN,
        Abi::Cdecl32,
        vec![],
        ReturnKind::ViaHiddenPointer { size: 12 },
    )?;
    assert_eq!(r.eax as u64, e.return_slot().unwrap());
    assert_eq!(&e.read_return_struct()?[..4], &MARKER.to_le_bytes());
    Ok(e)
}
fn check(failures: &mut usize, label: &str, pass: bool, detail: impl std::fmt::Display) {
    println!("{} {label}: {detail}", if pass { "PASS" } else { "FAIL" });
    *failures += usize::from(!pass);
}
fn legacy(
    e: &mut FunctionExecutor<'_>,
    with_return: bool,
    address: u64,
    args: Vec<ArgumentType>,
    kind: ReturnKind,
) -> Result<()> {
    if with_return {
        e.execute_function_with_return(address, args, kind)
    } else {
        e.execute_function(address, args)
    }
}
#[test]
fn legacy_x86_admission_and_zero_argument_compatibility() -> Result<()> {
    let mut failures = 0;
    // Real successful explicit-32 and unchanged Win64 controls run first.
    let mut e = FunctionExecutor::new(&P32)?;
    let r = e.execute_win32_function(
        CODE,
        Abi::Cdecl32,
        vec![Win32Argument::Integer(MARKER)],
        ReturnKind::InRegister,
    )?;
    check(
        &mut failures,
        "EXPLICIT32_ARGUMENT_CONTROL",
        r.eax == MARKER && r.esp_after == r.entry_esp + 4,
        format!(
            "eax={:#x} entry={:#x} after={:#x}",
            r.eax, r.entry_esp, r.esp_after
        ),
    );
    let mut e = FunctionExecutor::new(&P64)?;
    e.execute_function(CODE, vec![ArgumentType::Integer(MARKER as u64)])?;
    check(
        &mut failures,
        "WIN64_ARGUMENT_CONTROL",
        e.get_return_value() == MARKER as u64,
        e.get_return_value(),
    );
    e.reset_call_stack();
    e.execute_function_with_return(HIDDEN, vec![], ReturnKind::ViaHiddenPointer { size: 12 })?;
    check(
        &mut failures,
        "WIN64_HIDDEN_CONTROL",
        &e.read_return_struct()?[..4] == MARKER.to_le_bytes().as_slice(),
        format!("slot={:?}", e.return_slot()),
    );
    let variants = vec![
        ArgumentType::Integer(MARKER as u64),
        ArgumentType::Pointer(0x1234),
        ArgumentType::Float(1.5),
        ArgumentType::Float32(1.5),
        ArgumentType::FName(FName {
            comparison_index: 1,
            value: 2,
        }),
        ArgumentType::FString(FString {
            data: Some(vec![65, 0]),
            num: 1,
            max: 2,
        }),
    ];
    for with_return in [false, true] {
        for argument in variants.clone() {
            let mut e = seeded32()?;
            let before = state(&mut e)?;
            let result = legacy(
                &mut e,
                with_return,
                RET,
                vec![argument.clone()],
                ReturnKind::InRegister,
            );
            let unchanged = state(&mut e)? == before;
            let guided = result
                .as_ref()
                .err()
                .is_some_and(|err| err.to_string().contains("execute_win32_function"));
            check(
                &mut failures,
                &format!("REJECT_ARGS with_return={with_return} {argument:?}"),
                result.is_err() && unchanged && guided,
                format!("result={result:?} unchanged={unchanged} guided={guided}"),
            );
        }
        let mut e = seeded32()?;
        let before = state(&mut e)?;
        let prior_sp = e.vm_context.engine.reg_read(Register::ESP);
        let result = legacy(&mut e, with_return, STACK, vec![], ReturnKind::InRegister);
        let entry = e.vm_context.engine.reg_read(Register::EAX);
        let after = e.vm_context.engine.reg_read(Register::ESP);
        let ip = e.vm_context.engine.reg_read(Register::RIP);
        check(
            &mut failures,
            &format!("ZERO_ARGS with_return={with_return}"),
            result.is_ok()
                && (entry + 4) % 16 == 0
                && after == entry + 4
                && after == prior_sp
                && ip == e.vm_context.layout.return_sentinel()
                && e.return_slot().is_none()
                && e.read_fstring_outputs()?.is_empty(),
            format!(
                "result={result:?} entry={entry:#x} after={after:#x} prior_slot={:?} slot={:?}",
                before.slot,
                e.return_slot()
            ),
        );
        for iteration in 1..=2 {
            let result = legacy(&mut e, with_return, STACK, vec![], ReturnKind::InRegister);
            let sp = e.vm_context.engine.reg_read(Register::ESP);
            check(
                &mut failures,
                &format!("REPEAT_ZEROARG with_return={with_return} iteration={iteration}"),
                result.is_ok() && sp == prior_sp,
                format!("result={result:?} prior={prior_sp:#x} after={sp:#x}"),
            );
        }
        let mut e = FunctionExecutor::new(&P32)?;
        let result = legacy(&mut e, with_return, BAD_POP, vec![], ReturnKind::InRegister);
        check(
            &mut failures,
            &format!("STACK_DISCIPLINE with_return={with_return}"),
            result
                .as_ref()
                .err()
                .is_some_and(|err| err.to_string().contains("difference is 4")),
            format!("result={result:?}"),
        );
    }
    for kind in [
        ReturnKind::ViaHiddenPointer { size: 12 },
        ReturnKind::InRegisterPair,
        ReturnKind::OnFpuStack,
    ] {
        let mut e = seeded32()?;
        let before = state(&mut e)?;
        let result = e.execute_function_with_return(RET, vec![], kind);
        let unchanged = state(&mut e)? == before;
        check(
            &mut failures,
            &format!("EXPLICIT_ONLY_RETURN {kind:?}"),
            result.is_err() && unchanged,
            format!("result={result:?} unchanged={unchanged}"),
        );
    }
    // Public explicit32 return support must not be lost through legacy guards.
    for kind in [ReturnKind::InRegisterPair, ReturnKind::OnFpuStack] {
        let mut e = FunctionExecutor::new(&P32)?;
        let address = if kind == ReturnKind::InRegisterPair {
            PAIR
        } else {
            FPU
        };
        let result = e.execute_win32_function(address, Abi::Cdecl32, vec![], kind);
        check(
            &mut failures,
            &format!("EXPLICIT32_RETURN_CONTROL {kind:?}"),
            result.as_ref().is_ok_and(|outcome| {
                if kind == ReturnKind::InRegisterPair {
                    outcome.return_pair() == 0x2468_ace0_1357_9bdf
                } else {
                    outcome.st0 == 1.0
                }
            }),
            format!("result={result:?}"),
        );
    }
    // The subprocess test below checks these literal diagnostic sections.
    for (name, process, explicit) in [
        ("LEGACY32", &P32, false),
        ("EXPLICIT32", &P32, true),
        ("LEGACY64", &P64, false),
    ] {
        let mut e = FunctionExecutor::new(process)?;
        e.enable_tracing(true);
        println!("TRACE_{name}_BEGIN");
        for _ in 0..2 {
            if explicit {
                e.execute_win32_function(RET, Abi::Cdecl32, vec![], ReturnKind::InRegister)?;
            } else {
                e.execute_function(RET, vec![])?;
            }
        }
        check(
            &mut failures,
            &format!("TRACE_COUNT_{name}"),
            e.get_instruction_count() == 4,
            e.get_instruction_count(),
        );
        println!("TRACE_{name}_END");
    }
    println!("AU10_CHECK_FAILURES={failures}");
    if failures != 0 {
        bail!("AU10 behavioral admission/compatibility checks failed: {failures}");
    }
    Ok(())
}

// Capture through a child test binary, not process-global stdout redirection.
// --exact selects only the behavioral test, so this test cannot recurse.
// This follows the current_exe/--exact/--nocapture pattern used by api_census
// and cxx_fixture tests, but needs no environment mutation or native witness.
#[test]
fn legacy_trace_summaries_are_per_call_and_explicit32_stays_silent() -> Result<()> {
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "legacy_x86_admission_and_zero_argument_compatibility",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "behavioral child exited {}: stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?.replace("\r\n", "\n");
    anyhow::ensure!(
        stdout.contains("AU10_CHECK_FAILURES=0"),
        "behavioral child did not complete its checks: {stdout}"
    );
    for (name, expected) in [("LEGACY32", 2), ("EXPLICIT32", 0), ("LEGACY64", 2)] {
        let begin = format!("TRACE_{name}_BEGIN\n");
        let end = format!("TRACE_{name}_END\n");
        anyhow::ensure!(
            stdout.matches(&begin).count() == 1 && stdout.matches(&end).count() == 1,
            "missing or duplicate {name} trace markers: {stdout}"
        );
        let (_, tail) = stdout.split_once(&begin).expect("begin marker was counted");
        let (section, _) = tail.split_once(&end).expect("end marker must follow begin");
        let actual: Vec<_> = section
            .lines()
            .filter(|line| line.starts_with("[TRACE] Executed "))
            .collect();
        let expected_lines = vec!["[TRACE] Executed 2 instructions"; expected];
        anyhow::ensure!(
            actual == expected_lines,
            "{name}: expected summaries {expected_lines:?}, got {actual:?}: {section}"
        );
    }
    Ok(())
}
