//! Result type is supplied by the consumer, not inferred from the code or registers.
mod cxx_fixture;
mod pe_fixture;

use anyhow::{Context, Result};
use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{FunctionExecutor, PeExportTarget, PeProcess, read_pe_exports};
use remu64::Register;

#[test]
fn compiled_double_returns_in_xmm0() -> Result<()> {
    let target = cxx_fixture::Target::MSVC_X64
        .optimized()
        .with_flags(&["/TP"], &[]);
    let built = match cxx_fixture::build("../../probe_fixture/probe_fns.c", target) {
        Ok(built) => built,
        Err(skip) => {
            skip.require("RDEX_REQUIRE_PROBE_ORACLE");
            return Ok(());
        }
    };
    eprintln!(
        "scalar compiler witness: {} ({})",
        built.dll.display(),
        built.compiler
    );
    let pe = PeProcess::open(built.dll)?;
    let exports = read_pe_exports(pe.image())?;
    let export = exports
        .iter()
        .find(|e| e.names().any(|n| n == "probe_double"))
        .context("missing probe_double")?;
    let PeExportTarget::Address { rva } = export.target else {
        anyhow::bail!("unexpected forwarder")
    };
    let mut e = FunctionExecutor::new(&pe)?;
    e.execute_function(pe.base() + u64::from(rva), vec![])?;
    let regs = e.win64_scalar_registers()?;
    assert_eq!(regs.xmm0_f64().to_bits(), 123.625f64.to_bits());
    assert_eq!(regs.rax, e.get_return_value());
    Ok(())
}

#[test]
fn low_lane_preserves_payload_and_signed_zero_across_reuse() -> Result<()> {
    // RET leaves the chosen bits in both candidate registers. The high half
    // of XMM0 is unrelated; for f32 the next 32 bits are unrelated as well.
    let pe = PeProcess::from_bytes(
        "reg.dll",
        &Fixture::x64().section(Section::text(vec![0xc3])).build(),
    )?;
    let mut e = FunctionExecutor::new(&pe)?;
    let va = pe.base() + u64::from(TEXT_RVA);
    let first = 0xfeed_face_7fc0_0123u64;
    e.vm_context.engine.xmm_write(
        Register::XMM0,
        (u128::from(u64::MAX) << 64) | u128::from(first),
    );
    e.vm_context.engine.reg_write(Register::RAX, 42);
    e.execute_function(va, vec![])?;
    let snapshot = e.win64_scalar_registers()?;
    e.reset_for_reuse()?;
    e.vm_context
        .engine
        .xmm_write(Register::XMM0, u128::from((-0.0f64).to_bits()));
    e.execute_function(va, vec![])?;
    assert_eq!(
        e.win64_scalar_registers()?.xmm0_f64().to_bits(),
        (-0.0f64).to_bits()
    );
    assert_eq!(snapshot.xmm0_low64, first);
    assert_eq!(snapshot.xmm0_f32().to_bits(), 0x7fc0_0123);
    assert_eq!(snapshot.rax, 42);
    Ok(())
}

#[test]
fn x86_floating_results_are_not_read_as_win64_xmm0() -> Result<()> {
    let pe = PeProcess::from_bytes(
        "reg32.dll",
        &Fixture::x86().section(Section::text(vec![0xc3])).build(),
    )?;
    let e = FunctionExecutor::new(&pe)?;
    assert!(e.win64_scalar_registers().is_err());
    Ok(())
}

#[cfg(feature = "cli")]
mod synth_dump;

#[cfg(feature = "cli")]
#[test]
fn standalone_cli_reports_the_requested_width_and_no_value_after_error() -> Result<()> {
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::process::Command;
    use synth_dump::{Dump, Thread, context_x64};

    let base = 0x400000u64;
    let teb = 0x700000u64;
    let mut tib = vec![0; 4096];
    tib[0x30..0x38].copy_from_slice(&teb.to_le_bytes());
    let mut code = vec![0; 4096];
    // addsd xmm0,xmm1; mov eax,42; ret
    code[..10].copy_from_slice(&[0xf2, 0x0f, 0x58, 0xc1, 0xb8, 42, 0, 0, 0, 0xc3]);
    // mov eax,-0.0f bits; movd xmm0,eax; mov eax,42; ret
    code[16..31].copy_from_slice(&[
        0xb8, 0, 0, 0, 0x80, 0x66, 0x0f, 0x6e, 0xc0, 0xb8, 42, 0, 0, 0, 0xc3,
    ]);
    code[32..36].copy_from_slice(&[0x31, 0xd2, 0xf7, 0xf2]); // integer divide by zero
    let dump = Dump {
        memory: vec![(base, code), (teb, tib)],
        threads: Some(vec![Thread {
            id: 1,
            teb,
            stack_start: 0,
            stack_len: 0,
            context: context_x64(base, 0),
        }]),
        ..Default::default()
    };
    struct OwnedFile(PathBuf);
    impl Drop for OwnedFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("rdex-scalar-{}.dmp", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    let owned = OwnedFile(path);
    file.write_all(&dump.bytes())?;
    drop(file);
    for (options, args, expected) in [
        (
            &[][..],
            &["0x400000", "1.5", "2.25"][..],
            Some("Raw return register: 0x2a (42)"),
        ),
        (
            &["--return-format", "f64"],
            &["0x400000", "1.5", "2.25"],
            Some("XMM0 as f64: 3.75 (bits 0x400e000000000000)"),
        ),
        (
            &["--return-format", "f32"],
            &["0x400010"],
            Some("XMM0 as f32: -0 (bits 0x80000000)"),
        ),
        (&["--return-format", "f64"], &["0x400020"], None),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_rdex"))
            .args(options)
            .arg(&owned.0)
            .args(args)
            .output()?;
        let stdout = String::from_utf8(out.stdout)?;
        assert_eq!(
            out.status.success(),
            expected.is_some(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if let Some(line) = expected {
            assert!(stdout.lines().any(|s| s == line), "{stdout}");
        } else {
            assert!(!stdout.contains("XMM0 as") && !stdout.contains("Raw return register"));
            assert!(String::from_utf8_lossy(&out.stderr).contains("function execution failed"));
        }
    }
    Ok(())
}
