//! R21 known-truth oracle: ordinary MSVC /O2 /GS C functions, both widths.
//! RDEX_REQUIRE_PROBE_ORACLE=1 makes a missing native reference a failure.
//! Native LoadLibrary initialises the cookie/CRT; PeProcess does not run
//! DllMain. No compared function reads other initialised globals. Native
//! sentinels and frame layout are independent of function_probe's helpers.
const STRICT: &str = "RDEX_REQUIRE_PROBE_ORACLE";
fn unavailable_decision(reason: &str, strict: bool) {
    assert!(
        !strict,
        "{STRICT}=1: {reason}; native comparisons did not run"
    );
    eprintln!("skipping probe oracle: {reason}");
}
fn unavailable(reason: &str) {
    unavailable_decision(reason, std::env::var(STRICT).as_deref() == Ok("1"));
}
#[cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]
mod cxx_fixture;
#[cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]
#[path = "probe_fixture/native.rs"]
mod native;
#[cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]
mod comparison {
    use super::{
        cxx_fixture,
        native::{self, Arg, Frame, Native},
    };
    use rdex::crt_helpers::{self, CrtHelperOptions};
    use rdex::function_probe::*;
    use rdex::pe_exports::{PeExport, PeExportTarget, read_pe_exports};
    use rdex::{FunctionMap, ParsedImage, PeProcess, WindowsEnvironment};
    use std::{
        path::{Path, PathBuf},
        process::Command,
    };
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Check {
        Full,
        WideReturn,
        Double,
        Buffer,
        ShimBuffer,
        ShimPointer,
        Unmodelled,
        Fault,
        Loop,
        Gs,
    }
    struct Case {
        name: &'static str,
        abi: &'static str,
        args: Vec<Arg>,
        check: Check,
    }
    fn cases() -> Vec<Case> {
        use Arg::{Buffer as B, Int as I};
        use Check::*;
        vec![
            Case {
                name: "probe_leaf",
                abi: "cdecl",
                args: vec![I(17)],
                check: Full,
            },
            Case {
                name: "probe_nonvolatile",
                abi: "cdecl",
                args: vec![],
                check: Full,
            },
            Case {
                name: "probe_sd1",
                abi: "stdcall",
                args: vec![I(7)],
                check: Full,
            },
            Case {
                name: "probe_sd3",
                abi: "stdcall",
                args: vec![I(7), I(11), I(13)],
                check: Full,
            },
            Case {
                name: "probe_sd5",
                abi: "stdcall",
                args: vec![I(3), I(5), I(7), I(11), I(13)],
                check: Full,
            },
            Case {
                name: "probe_fc3",
                abi: "fastcall",
                args: vec![I(3), I(5), I(7)],
                check: Full,
            },
            Case {
                name: "probe_tc3",
                abi: "thiscall",
                args: vec![B, I(5), I(7)],
                check: Full,
            },
            Case {
                name: "probe_ret64",
                abi: "cdecl",
                args: vec![],
                check: WideReturn,
            },
            Case {
                name: "probe_double",
                abi: "cdecl",
                args: vec![],
                check: Double,
            },
            Case {
                name: "probe_sum5",
                abi: "cdecl",
                args: vec![I(2), I(3), I(5), I(7), I(11)],
                check: Full,
            },
            Case {
                name: "probe_mix",
                abi: "cdecl",
                args: vec![I(31), I(59)],
                check: Full,
            },
            Case {
                name: "probe_write",
                abi: "cdecl",
                args: vec![B],
                check: Buffer,
            },
            Case {
                name: "probe_read",
                abi: "cdecl",
                args: vec![B],
                check: Full,
            },
            Case {
                name: "probe_frame",
                abi: "cdecl",
                args: vec![I(13)],
                check: Full,
            },
            Case {
                name: "probe_gs",
                abi: "cdecl",
                args: vec![I(13)],
                check: Gs,
            },
            Case {
                name: "probe_alloca",
                abi: "cdecl",
                args: vec![I(0x1001)],
                check: Gs,
            },
            Case {
                name: "probe_heap",
                abi: "cdecl",
                args: vec![B],
                check: ShimBuffer,
            },
            Case {
                name: "probe_heap_pointer",
                abi: "cdecl",
                args: vec![],
                check: ShimPointer,
            },
            Case {
                name: "probe_unmodelled",
                abi: "cdecl",
                args: vec![],
                check: Unmodelled,
            },
            Case {
                name: "probe_div0",
                abi: "cdecl",
                args: vec![B],
                check: Fault,
            },
            Case {
                name: "probe_loop",
                abi: "cdecl",
                args: vec![],
                check: Loop,
            },
        ]
    }
    fn name(export: &PeExport) -> &str {
        export
            .name
            .as_deref()
            .unwrap_or("")
            .trim_start_matches(['_', '@', '?'])
            .split('@')
            .next()
            .unwrap_or("")
    }
    fn export<'a>(exports: &'a [PeExport], wanted: &str) -> &'a PeExport {
        exports
            .iter()
            .find(|e| name(e) == wanted)
            .unwrap_or_else(|| panic!("missing export {wanted}"))
    }
    fn rva(export: &PeExport) -> u32 {
        match export.target {
            PeExportTarget::Address { rva } => rva,
            _ => panic!("fixture export is forwarded"),
        }
    }
    struct Child {
        dir: PathBuf,
        exe: PathBuf,
    }
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    fn prepare_child_directory(dir: &Path, strict: bool) -> bool {
        match std::fs::create_dir_all(dir) {
            Ok(()) => true,
            Err(error) => {
                super::unavailable_decision(
                    &format!("cannot create {}: {error}", dir.display()),
                    strict,
                );
                false
            }
        }
    }
    #[test]
    fn child_directory_errors_skip_leniently_and_fail_strictly() {
        let bad = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml/child");
        assert!(!prepare_child_directory(&bad, false));
        assert!(std::panic::catch_unwind(|| prepare_child_directory(&bad, true)).is_err());
    }
    fn child() -> Option<Child> {
        let dir = std::env::temp_dir().join(format!("rdex-probe-oracle-{}", std::process::id()));
        if !prepare_child_directory(&dir, std::env::var(super::STRICT).as_deref() == Ok("1")) {
            return None;
        }
        let exe = dir.join("probe32.exe");
        let child = Child { dir, exe };
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/probe_fixture/native.rs");
        let output = Command::new("rustc")
            .args([
                "--edition",
                "2024",
                "--target",
                "i686-pc-windows-msvc",
                "-O",
                "-C",
                "debuginfo=0",
                "-C",
                "link-arg=/DEBUG:NONE",
            ])
            .arg(source)
            .arg("-o")
            .arg(&child.exe)
            .output();
        let output = match output {
            Ok(output) => output,
            Err(error) => {
                super::unavailable(&format!("cannot launch rustc: {error}"));
                return None;
            }
        };
        if !output.status.success() {
            super::unavailable(&format!(
                "cannot build WoW64 harness (install i686-pc-windows-msvc): {}",
                String::from_utf8_lossy(&output.stderr)
            ));
            return None;
        }
        Some(child)
    }
    fn parse_frame(gpr: &str, xmm: &str) -> Frame {
        Frame {
            gpr: gpr
                .split_whitespace()
                .map(|v| u64::from_str_radix(v, 16).unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            xmm: xmm
                .split_whitespace()
                .map(|v| u128::from_str_radix(v, 16).unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        }
    }
    fn native_run(
        exe: Option<&Path>,
        dll: &Path,
        symbol: &str,
        case: &Case,
        scratch: bool,
    ) -> Native {
        let Some(exe) = exe else {
            return native::run(dll, symbol, case.abi, &case.args, scratch);
        };
        let mut cmd = Command::new(exe);
        cmd.arg(dll)
            .arg(symbol)
            .arg(case.abi)
            .arg(if scratch { "scratch" } else { "plain" });
        for a in &case.args {
            cmd.arg(match a {
                Arg::Int(v) => v.to_string(),
                Arg::Buffer => "b".into(),
                Arg::Sentinel => "s".into(),
            });
        }
        let output = cmd.output().expect("launch WoW64 native harness");
        assert!(
            output.status.success(),
            "native {symbol}: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 6, "{text}");
        let meta: Vec<_> = lines[0]
            .split_whitespace()
            .map(|v| u64::from_str_radix(v, 16).unwrap())
            .collect();
        Native {
            before: parse_frame(lines[1], lines[2]),
            after: parse_frame(lines[3], lines[4]),
            buffer: (0..8)
                .map(|i| u8::from_str_radix(&lines[5][i * 2..i * 2 + 2], 16).unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            arena: meta[0],
            stack: (meta[1], meta[2]),
            image: meta[3],
            buffer_va: meta[4],
        }
    }
    #[derive(Debug, PartialEq, Eq)]
    enum Value {
        Raw(u64),
        Scratch(u64, u64),
        Stack(i64),
        Buffer(u64),
    }
    fn value(v: u64, sp: u64, arena: Option<u64>, buffer: u64, stack: (u64, u64)) -> Value {
        if buffer <= v && v < buffer + 8 {
            return Value::Buffer(v - buffer);
        }
        if let Some(base) = arena
            && base <= v
            && v < base + 112 * 8192
        {
            return Value::Scratch((v - base) / 8192, (v - base) % 8192);
        }
        if stack.0 <= v && v < stack.1 {
            return Value::Stack(v as i64 - sp as i64);
        }
        Value::Raw(v)
    }
    // §4.2: cookie and native-stack dependent volatile values, by name.
    const COOKIE_VOLATILE_EXCLUSIONS: &[(bool, &str, &str, usize)] = &[
        (false, "probe_gs", "ECX", 1),
        (false, "probe_gs", "EDX", 2),
        (false, "probe_alloca", "ECX", 1),
        (false, "probe_alloca", "EDX", 2),
        (true, "probe_gs", "RCX", 1),
        (true, "probe_alloca", "RCX", 1),
    ];
    fn excluded(
        exclusions: &[(bool, &str, &str, usize)],
        wide: bool,
        name: &str,
        reg: usize,
    ) -> bool {
        exclusions.iter().any(|&(w, n, register, index)| {
            w == wide && n == name && index == reg && register == gpr_name(wide, reg)
        })
    }
    fn gpr_name(wide: bool, reg: usize) -> &'static str {
        const X64: [&str; 16] = [
            "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11",
            "R12", "R13", "R14", "R15",
        ];
        const X86: [&str; 8] = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"];
        if wide { X64[reg] } else { X86[reg] }
    }
    #[test]
    fn named_exclusions_match_the_actual_register() {
        for &(wide, _, register, n) in COOKIE_VOLATILE_EXCLUSIONS {
            assert_eq!(register, gpr_name(wide, n));
        }
        assert_ne!("EDX", gpr_name(false, 1));
        assert!(!excluded(
            &[(false, "probe_gs", "EDX", 1)],
            false,
            "probe_gs",
            1
        ));
        assert!(excluded(COOKIE_VOLATILE_EXCLUSIONS, false, "probe_gs", 1));
    }
    fn compare(case: &Case, wide: bool, scratch: bool, r: &ProbeReport, n: &Native, buffer: u64) {
        assert_eq!(
            r.ending,
            ProbeEnding::Returned,
            "{}: {:?}",
            case.name,
            r.findings
        );
        let emu_arena = scratch.then(|| r.regs_entry.gpr[0] - 2048);
        let emu_stack = (r.regs_entry.gpr[4] - 0x100000, r.regs_entry.gpr[4] + 4096);
        let ev = |v| value(v, r.regs_entry.gpr[4], emu_arena, buffer, emu_stack);
        let nv = |v| {
            value(
                v,
                n.before.gpr[4],
                scratch.then_some(n.arena),
                n.buffer_va,
                n.stack,
            )
        };
        let nv_regs: &[usize] = if wide {
            &[3, 5, 6, 7, 12, 13, 14, 15]
        } else {
            &[3, 5, 6, 7]
        };
        for reg in 0..if wide { 16 } else { 8 } {
            if reg == 4 {
                continue;
            }
            assert_eq!(
                ev(r.regs_entry.gpr[reg]),
                nv(n.before.gpr[reg]),
                "entry {} gpr {reg}",
                case.name
            );
            if nv_regs.contains(&reg) {
                assert_eq!(
                    ev(r.regs_after.gpr[reg]),
                    nv(n.after.gpr[reg]),
                    "{} nonvolatile {reg}",
                    case.name
                );
                continue;
            }
            if excluded(COOKIE_VOLATILE_EXCLUSIONS, wide, case.name, reg) {
                continue;
            } // cookie/stack dependent RCX, explicitly excluded
            if matches!(case.check, Check::ShimBuffer | Check::ShimPointer) {
                match &r.reg_provenance.gpr[reg] {
                    Provenance::Poisoned { .. } => continue,
                    Provenance::ShimReturn { .. }
                        if reg == 0 && case.check == Check::ShimPointer =>
                    {
                        continue;
                    } // only this source function returns HeapAlloc's answer
                    Provenance::Run => {}
                    other => panic!("{} volatile {reg}: unexpected {other:?}", case.name),
                }
            }
            assert_eq!(
                ev(r.regs_after.gpr[reg]),
                nv(n.after.gpr[reg]),
                "{} volatile {reg}",
                case.name
            );
        }
        for reg in 0..if wide { 16 } else { 8 } {
            assert_eq!(r.regs_entry.xmm[reg], n.before.xmm[reg], "entry XMM {reg}");
            if matches!(case.check, Check::ShimBuffer | Check::ShimPointer)
                && reg < if wide { 6 } else { 8 }
            {
                match &r.reg_provenance.xmm[reg] {
                    Provenance::Poisoned { .. } => continue,
                    Provenance::Run => {}
                    other => panic!("{} volatile XMM {reg}: unexpected {other:?}", case.name),
                }
            }
            assert_eq!(
                r.regs_after.xmm[reg], n.after.xmm[reg],
                "{} XMM {reg}",
                case.name
            );
        }
        let native_pop = n.after.gpr[4] as i64 - n.before.gpr[4] as i64 - if wide { 8 } else { 4 };
        assert_eq!(r.callee_pop(), Some(native_pop), "{} callee pop", case.name);
        if matches!(case.check, Check::Buffer | Check::ShimBuffer) {
            let bits = if wide {
                r.regs_after.gpr[0]
            } else {
                r.regs_after.gpr[0] | r.regs_after.gpr[2] << 32
            };
            assert_eq!(
                bits.to_le_bytes(),
                n.buffer,
                "{} all eight caller-buffer bytes",
                case.name
            );
        }
    }
    fn assert_nonvolatile_body(image: &rdex::PeImage, export: &PeExport, wide: bool) {
        use iced_x86::{Decoder, DecoderOptions, InstructionInfoFactory, Mnemonic, Register};
        let mut bytes = [0; 512];
        use remu64::memory::MemoryTrait;
        image
            .as_memory()
            .read(image.base() + u64::from(rva(export)), &mut bytes)
            .unwrap();
        let mut decoder = Decoder::with_ip(
            if wide { 64 } else { 32 },
            &bytes,
            image.base() + u64::from(rva(export)),
            DecoderOptions::NONE,
        );
        let mut info = InstructionInfoFactory::new();
        let mut used = std::collections::BTreeSet::new();
        let mut returned = false;
        while decoder.can_decode() {
            let instruction = decoder.decode();
            assert!(!instruction.is_invalid());
            used.extend(
                info.info(&instruction)
                    .used_registers()
                    .iter()
                    .map(|r| r.register().full_register()),
            );
            if instruction.mnemonic() == Mnemonic::Ret {
                returned = true;
                break;
            }
        }
        assert!(returned, "nonvolatile fixture has no bounded return");
        let mut expected = vec![Register::RBX, Register::RBP, Register::RSI, Register::RDI];
        if wide {
            expected.extend([
                Register::R12,
                Register::R13,
                Register::R14,
                Register::R15,
                Register::XMM6,
                Register::XMM7,
                Register::XMM8,
                Register::XMM9,
                Register::XMM10,
                Register::XMM11,
                Register::XMM12,
                Register::XMM13,
                Register::XMM14,
                Register::XMM15,
            ]);
        }
        for reg in expected {
            assert!(
                used.contains(&reg.full_register()),
                "fixture does not use {reg:?}"
            );
        }
    }
    pub fn run() {
        for n in 0..16 {
            assert_eq!(plain_sentinel(n), native::PLAIN[n as usize]);
            assert_eq!(xmm_sentinel(n), native::XMM[n as usize]);
        }
        let defaults = ProbeSentinels::default();
        assert_eq!(
            defaults.plain_gpr.iter().map(|p| p.1).collect::<Vec<_>>(),
            native::PLAIN
        );
        assert_eq!(
            defaults.xmm.iter().map(|p| p.1).collect::<Vec<_>>(),
            native::XMM
        );
        let mut widths = 0;
        let mut comparisons = 0;
        let mut expected_comparisons = 0;

        assert!(
            !WindowsEnvironment::new(0)
                .implemented_names()
                .iter()
                .any(|n| n.eq_ignore_ascii_case("GetCurrentProcessorNumber")),
            "fixed probe_unmodelled import GetCurrentProcessorNumber acquired a shim; replace the fixture's fixed source deliberately"
        );
        for wide in [true, false] {
            let child = if wide {
                None
            } else {
                let Some(child) = child() else { continue };
                Some(child)
            };
            let mut contract_count = 0;
            let target = if wide {
                cxx_fixture::Target::MSVC_X64
            } else {
                cxx_fixture::Target::MSVC_X86
            }
            .optimized()
            .with_flags(&["/TP"], &[]);
            let built = match cxx_fixture::build("../../probe_fixture/probe_fns.c", target) {
                Ok(b) => b,
                Err(skip) => {
                    skip.require(super::STRICT);
                    continue;
                }
            };
            eprintln!(
                "probe fixture {}: {} (cached={})",
                if wide { "x64" } else { "x86" },
                built.compiler,
                built.cached
            );
            let p = PeProcess::open(&built.dll).unwrap();
            let image = p.image();
            let exports = read_pe_exports(image).unwrap();
            assert_nonvolatile_body(image, export(&exports, "probe_nonvolatile"), wide);
            let buffer = image.base() + u64::from(rva(export(&exports, "probe_buffer")));
            let parsed = ParsedImage::new(image);
            let map = FunctionMap::of_parsed(&parsed, None);
            let helpers =
                crt_helpers::crt_helpers(&parsed, &map, &CrtHelperOptions::new()).unwrap();
            eprintln!("R22 helpers: {}", helpers.helpers.len());
            let mut env = ProbeEnvironment::new(&p, image).unwrap();
            for scratch in [true, false] {
                for case in cases()
                    .into_iter()
                    .filter(|c| wide || c.check != Check::Double)
                {
                    let exp = export(&exports, case.name);
                    let symbol = exp.name.as_deref().unwrap();
                    let abi = if wide {
                        ProbeAbi::Win64
                    } else {
                        match case.abi {
                            "stdcall" => ProbeAbi::Stdcall,
                            "fastcall" => ProbeAbi::Fastcall,
                            "thiscall" => ProbeAbi::Thiscall,
                            _ => ProbeAbi::Cdecl,
                        }
                    };
                    let args = case
                        .args
                        .iter()
                        .map(|a| match a {
                            Arg::Int(v) => ProbeArg::Int(*v),
                            Arg::Buffer if scratch => ProbeArg::Sentinel,
                            Arg::Buffer => ProbeArg::Int(buffer),
                            Arg::Sentinel => ProbeArg::Sentinel,
                        })
                        .collect();
                    let mut i = ProbeInput::new(image.base() + u64::from(rva(exp)), abi)
                        .with_args(args)
                        .with_crt_helpers(&helpers);
                    i.sentinels.kind = if scratch {
                        SentinelKind::ScratchPointers
                    } else {
                        SentinelKind::Plain
                    };
                    let r = probe_function(&mut env, &i).unwrap();
                    contract_count += r
                        .calls
                        .iter()
                        .filter(|c| matches!(c.modelled, CallModel::CrtContract { .. }))
                        .count();
                    let native_case = if case.check == Check::Fault {
                        Case {
                            name: "probe_native_fault",
                            abi: "cdecl",
                            args: vec![],
                            check: Check::Full,
                        }
                    } else {
                        Case {
                            name: case.name,
                            abi: case.abi,
                            args: case.args.clone(),
                            check: case.check,
                        }
                    };
                    let symbol = if case.check == Check::Fault {
                        export(&exports, native_case.name).name.as_deref().unwrap()
                    } else {
                        symbol
                    };
                    let n = native_run(
                        child.as_ref().map(|c| c.exe.as_path()),
                        &built.dll,
                        symbol,
                        &native_case,
                        scratch,
                    );
                    match case.check {
                        Check::Unmodelled => assert!(
                            matches!(&r.ending,ProbeEnding::StoppedAtUnmodelledImport{name,..} if name=="GetCurrentProcessorNumber")
                        ),
                        Check::Fault => assert!(
                            matches!(r.ending,ProbeEnding::GuestException{code,..} if u64::from(code)==n.after.gpr[0])
                        ),
                        Check::Loop => assert!(matches!(r.ending, ProbeEnding::StepLimit { .. })),
                        _ => {
                            let emu_buffer = if scratch {
                                r.regs_entry.gpr[0] - 2048 + 80 * 8192 + 2048
                            } else {
                                buffer
                            };
                            compare(&case, wide, scratch, &r, &n, emu_buffer);
                        }
                    }
                    comparisons += 1;
                    eprintln!(
                        "  {} {} {} {:?}",
                        if wide { "x64" } else { "x86" },
                        if scratch { "scratch" } else { "plain" },
                        case.name,
                        r.ending
                    );
                }
            }
            eprintln!(
                "{} CRT-contract calls: {contract_count} (expected 0)",
                if wide { "x64" } else { "x86" }
            );
            assert_eq!(contract_count, 0);
            expected_comparisons += if wide { 42 } else { 40 };
            widths += 1;
        }
        if std::env::var(super::STRICT).as_deref() == Ok("1") {
            assert_eq!(widths, 2, "both widths must execute");
        }
        assert_eq!(
            comparisons, expected_comparisons,
            "21 x64 and 20 x86 cases, both sentinel kinds"
        );
        eprintln!(
            "probe known truth: {comparisons} comparisons, {widths} widths and both sentinel kinds"
        );
    }
}
#[test]
fn known_truth_matches_native_at_both_widths_and_sentinel_kinds() {
    let runners: &[fn()] = &[
        #[cfg(all(windows, target_arch = "x86_64", feature = "oracle"))]
        comparison::run,
    ];
    if let Some(run) = runners.first() {
        run()
    } else {
        unavailable("requires Windows x86-64 and the oracle feature")
    }
}
#[test]
fn strict_mode_refuses_a_missing_native_reference() {
    assert!(
        std::panic::catch_unwind(|| unavailable_decision("missing native reference", true))
            .is_err()
    );
}
