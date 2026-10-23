//! Off-line S1 evidence. Set `RDEX_PROBE_S1_MEASURE=1` and optionally
//! `RDEX_PROBE_S1_DUMP` to a captured minidump (with
//! `RDEX_PROBE_S1_NATIVE_VIEW=1` for a native WoW64 writer), then run under
//! `cargo xtask host-lock`. Ordinary gate runs compile this code but do not
//! take machine-dependent timing measurements.

use super::*;
use crate::pe_exports::{PeExportTarget, read_pe_exports};
use crate::pe_imports::{ImportName, read_pe_imports};
use crate::pe_process::PeProcess;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use std::path::Path;
use std::time::Instant;

fn milliseconds(mut values: Vec<f64>) -> (f64, f64) {
    values.sort_by(f64::total_cmp);
    (
        values[values.len() / 2],
        values[(values.len() * 99).div_ceil(100).saturating_sub(1)],
    )
}

fn measure(process: &dyn ProcessTrait, image: &PeImage, label: &str) {
    let start = Instant::now();
    let mut env = ProbeEnvironment::new(process, image).expect("measurement environment builds");
    let build = start.elapsed().as_secs_f64() * 1000.0;
    let mut times = Vec::new();
    for _ in 0..201 {
        // Dirty an arena page and host-side bookkeeping before
        // restoring: measure overlay destruction as well as snapshot copies.
        let address = env.state.arena_base;
        env.state
            .engine()
            .memory
            .write(address, &[0xA5; 4096])
            .unwrap();
        env.state
            .win_state()
            .objects
            .create_event(true, false, None);
        let start = Instant::now();
        env.state.restore();
        times.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    let (median, p99) = milliseconds(times);
    println!(
        "S1 {label}: modules={} handles={} build_ms={build:.3} restore_median_ms={median:.6} restore_p99_ms={p99:.6}",
        process.list_modules().len(),
        process.handles().len()
    );
    // Test-only one-instruction return in the executable page, to measure
    // the public probe's restore + frame + minimal run as an upper bound on
    // set-up cost. The original process and image are never written.
    let entry = env.state.executable[0].0;
    env.state
        .engine()
        .memory
        .write_code(entry, &[0xC3])
        .unwrap();
    // A dump can carry a non-executable current protection for bytes whose
    // PE section is executable. This controlled return is a timing fixture,
    // so give only its copied page execute permission in the private overlay.
    env.state
        .engine()
        .memory
        .protect(entry & !0xFFF, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    env.state.retake_snapshot();
    let input = ProbeInput::new(
        entry,
        if image.is_64_bit() {
            ProbeAbi::Win64
        } else {
            ProbeAbi::Cdecl
        },
    );
    let mut times = Vec::new();
    for _ in 0..201 {
        let start = Instant::now();
        let report = probe_function(&mut env, &input).unwrap();
        assert_eq!(report.ending, ProbeEnding::Returned);
        times.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    let (median, p99) = milliseconds(times);
    println!(
        "S1 {label}: restore_frame_ret_median_ms={median:.6} restore_frame_ret_p99_ms={p99:.6}"
    );
}

fn first(image: &PeImage, address: u64) -> Option<iced_x86::Instruction> {
    let rva = usize::try_from(address.checked_sub(image.base())?).ok()?;
    let end = rva.saturating_add(15).min(image.image().len());
    let bytes = image.image().get(rva..end)?;
    let instruction = Decoder::with_ip(
        if image.is_64_bit() { 64 } else { 32 },
        &bytes,
        address,
        DecoderOptions::NONE,
    )
    .decode();
    (!instruction.is_invalid()).then_some(instruction)
}

fn iat_slot(instruction: &iced_x86::Instruction) -> Option<u64> {
    (instruction.op0_kind() == OpKind::Memory
        && (instruction.is_ip_rel_memory_operand()
            || (instruction.memory_base() == iced_x86::Register::None
                && instruction.memory_index() == iced_x86::Register::None)))
        .then(|| {
            if instruction.is_ip_rel_memory_operand() {
                instruction.ip_rel_memory_address()
            } else {
                instruction.memory_displacement64()
            }
        })
}

fn own_iat_export_share(image: &PeImage, label: &str) {
    let imports: BTreeSet<_> = read_pe_imports(image)
        .unwrap()
        .into_iter()
        .map(|import| image.base() + u64::from(import.iat_rva))
        .collect();
    let exports = read_pe_exports(image).unwrap();
    let mut forwarded = 0;
    let mut code = 0;
    let mut stubs = 0;
    for export in &exports {
        let PeExportTarget::Address { rva } = export.target else {
            forwarded += 1;
            continue;
        };
        if !image.is_code_rva(rva) {
            continue;
        }
        code += 1;
        if let Some(instruction) = first(image, image.base() + u64::from(rva))
            && instruction.mnemonic() == Mnemonic::Jmp
            && iat_slot(&instruction).is_some_and(|slot| imports.contains(&slot))
        {
            stubs += 1;
        }
    }
    println!(
        "S1 {label}: exports={} forwarded={forwarded} code={code} own_iat_jmp={stubs} share_all={:.6} share_code={:.6}",
        exports.len(),
        stubs as f64 / exports.len().max(1) as f64,
        stubs as f64 / code.max(1) as f64
    );
}

fn eh4_transfers(image: &PeImage, label: &str) {
    let common: BTreeSet<_> = read_pe_imports(image).unwrap().into_iter().filter(|import|
        matches!(&import.name, ImportName::Named(name) if name.contains("except_handler4_common")))
        .map(|import| image.base() + u64::from(import.iat_rva)).collect();
    let seeds = crate::pe_seeds::entry_points(image).unwrap();
    let mut calls = 0;
    let mut jumps = 0;
    let mut handlers = 0;
    for seed in seeds
        .iter()
        .filter(|seed| seed.kind == crate::pe_seeds::EntryKind::SeHandler)
    {
        handlers += 1;
        let mut at = seed.va;
        for _ in 0..32 {
            let Some(instruction) = first(image, at) else {
                break;
            };
            let slot = iat_slot(&instruction).or_else(|| {
                if matches!(
                    instruction.op0_kind(),
                    OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    first(image, instruction.near_branch_target())
                        .filter(|stub| stub.mnemonic() == Mnemonic::Jmp)
                        .and_then(|stub| iat_slot(&stub))
                } else {
                    None
                }
            });
            if slot.is_some_and(|slot| common.contains(&slot)) {
                match instruction.mnemonic() {
                    Mnemonic::Call => calls += 1,
                    Mnemonic::Jmp => jumps += 1,
                    _ => {}
                }
                break;
            }
            if !matches!(
                instruction.flow_control(),
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
            ) {
                break;
            }
            at = instruction.next_ip();
        }
    }
    println!(
        "S1 {label}: safeseh_handlers={handlers} handler4_common_slots={} anchored_call={calls} anchored_jmp={jumps} other_handlers={}",
        common.len(),
        handlers - calls - jumps
    );
}

#[test]
#[ignore = "off-line: RDEX_PROBE_S1_MEASURE=1 cargo xtask host-lock -- cargo test -p rdex --features oracle --lib function_probe::run::measurements -- --ignored"]
fn s1_measurements() {
    let windows =
        std::env::var_os("SystemRoot").expect("Windows image measurements need SystemRoot");
    for folder in ["System32", "SysWOW64"] {
        let path = Path::new(&windows).join(folder).join("kernel32.dll");
        let process = PeProcess::open(&path).unwrap();
        own_iat_export_share(process.image(), &format!("{folder}/kernel32.dll"));
        measure(
            &process,
            process.image(),
            &format!("PE {folder}/kernel32.dll"),
        );
    }
    for name in [
        "ntdll.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "ucrtbase.dll",
        "combase.dll",
        "msvcrt.dll",
    ] {
        let path = Path::new(&windows).join("SysWOW64").join(name);
        let image = PeImage::load(&std::fs::read(path).unwrap()).unwrap();
        eh4_transfers(&image, &format!("SysWOW64/{name}"));
    }
    if let Some(folder) = std::env::var_os("RDEX_PROBE_S1_DUMP") {
        let native_view = std::env::var_os("RDEX_PROBE_S1_NATIVE_VIEW").is_some();
        let dump = if native_view {
            crate::MinidumpLoader::load_native_view_of_wow64(Path::new(&folder))
        } else {
            crate::MinidumpLoader::load(Path::new(&folder))
        }
        .unwrap();
        println!("S1 dump native_view={native_view}");
        let memory = ProcessTrait::create_memory(&dump).unwrap();
        let module =
            ProcessTrait::get_module_by_name(&dump, "ntdll.dll").expect("dump contains ntdll");
        let image = PeImage::from_mapped_memory(memory.as_ref(), module.base_address).unwrap();
        measure(&dump, &image, "minidump/ntdll.dll");
    }
}

/// Offline A6 measurement: use identical debug/release shape before and after.
#[test]
#[ignore = "offline one-MiB REP recorder timing; run under host-lock"]
fn one_mib_rep_stosb_recorder() {
    let process = super::tests::process(true, &[0xf3, 0xaa, 0xc3]);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    env.state
        .engine()
        .memory
        .map(0x10000, 1 << 20, Permission::READ | Permission::WRITE)
        .unwrap();
    env.state.retake_snapshot();
    let mut input = ProbeInput::new(process.image().base() + 0x1000, ProbeAbi::Win64);
    input.sentinels.kind = SentinelKind::Plain;
    for (reg, value) in &mut input.sentinels.plain_gpr {
        match reg {
            0 => *value = 0x5a,
            1 => *value = 1 << 20,
            7 => *value = 0x10000,
            _ => {}
        }
    }
    input.limits.max_accesses = 2 << 20;
    let mut times = vec![];
    for n in 0..8 {
        let start = Instant::now();
        let report = probe_function(&mut env, &input).unwrap();
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(report.ending, ProbeEnding::Returned);
        assert_eq!(report.bytes_written, 1 << 20);
        assert_eq!(report.writes.len(), 1);
        if n != 0 {
            times.push(ms);
        }
    }
    let (median, p99) = milliseconds(times);
    eprintln!("one-MiB REP STOSB: median={median:.3} ms p99={p99:.3} ms (7, one warmup)");
}
