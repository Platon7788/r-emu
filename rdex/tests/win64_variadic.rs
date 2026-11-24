mod cxx_fixture;
mod pe_fixture;
use anyhow::{Context, Result, ensure};
use rdex::{
    ArgumentType::*, FunctionExecutor, PeExportTarget, PeProcess, ReturnKind, read_pe_exports,
};
use remu64::Register;

fn verify_score(pe: &PeProcess) -> Result<()> {
    let exports = read_pe_exports(pe.image())?;
    let address = |name: &str| -> Result<u64> {
        let e = exports
            .iter()
            .find(|e| e.names().any(|n| n == name))
            .context("missing fixture export")?;
        let PeExportTarget::Address { rva } = e.target else {
            anyhow::bail!("fixture forwarder")
        };
        Ok(pe.base() + u64::from(rva))
    };
    let mut e = FunctionExecutor::new(pe)?;
    e.execute_function(address("reference_score")?, vec![])?;
    let reference = e.get_return_value() as u32;
    ensure!(
        reference == 87,
        "compiled caller returned {reference}, expected 87"
    );
    e.reset_for_reuse()?;
    e.vm_context.engine.reg_write(Register::R8, 0);
    e.vm_context.engine.reg_write(Register::R9, 0);
    e.execute_win64_variadic_function(
        address("variadic_score")?,
        vec![Float32(1.25), Integer(3)],
        vec![Float32(2.5), Float(-3.5), Float32(4.25)],
        ReturnKind::InRegister,
    )?;
    let direct = e.get_return_value() as u32;
    ensure!(direct == reference, "direct={direct} compiled={reference}");
    Ok(())
}

#[test]
fn compiled_va_list_agrees_with_its_own_caller() -> Result<()> {
    let target = cxx_fixture::Target::MSVC_X64
        .optimized()
        .with_flags(&["/GS-"], &[]);
    let built = match cxx_fixture::build("variadic_score.c", target) {
        Ok(built) => built,
        Err(skip) => {
            skip.require("RDEX_REQUIRE_PROBE_ORACLE");
            return Ok(());
        }
    };
    eprintln!(
        "compiled varargs fixture: {} ({})",
        built.dll.display(),
        built.compiler
    );
    verify_score(&PeProcess::open(built.dll)?)
}

#[test]
fn register_copies_follow_the_hidden_pointer_and_only_the_tail_is_promoted() -> Result<()> {
    use pe_fixture::{Fixture, Section, TEXT_RVA};
    let pe = PeProcess::from_bytes(
        "ret.dll",
        &Fixture::x64().section(Section::text(vec![0xc3])).build(),
    )?;
    let va = pe.base() + u64::from(TEXT_RVA);
    let mut e = FunctionExecutor::new(&pe)?;
    let nan_bits = 0x7ff8_0000_0000_0042;
    e.execute_win64_variadic_function(
        va,
        vec![Float32(-1.25)],
        vec![Float(f64::from_bits(nan_bits)), Float32(-0.0)],
        ReturnKind::ViaHiddenPointer { size: 16 },
    )?;
    let engine = &e.vm_context.engine;
    assert_eq!(Some(engine.reg_read(Register::RCX)), e.return_slot());
    for (gpr, xmm, bits) in [
        (
            Register::RDX,
            Register::XMM1,
            u64::from((-1.25_f32).to_bits()),
        ),
        (Register::R8, Register::XMM2, nan_bits),
        (Register::R9, Register::XMM3, (-0.0_f64).to_bits()),
    ] {
        assert_eq!(engine.reg_read(gpr), bits);
        assert_eq!(engine.xmm_read(xmm) as u64, bits);
    }
    e.reset_for_reuse()?;
    e.vm_context.engine.reg_write(Register::RCX, 42);
    e.execute_function(va, vec![Float32(-1.25)])?;
    assert_eq!(e.vm_context.engine.reg_read(Register::RCX), 42);
    assert_eq!(
        e.vm_context.engine.xmm_read(Register::XMM0) as u32,
        (-1.25_f32).to_bits()
    );
    Ok(())
}

#[test]
fn explicit_win64_variadic_entry_rejects_x86_before_setup() -> Result<()> {
    use pe_fixture::{Fixture, Section, TEXT_RVA};
    let pe = PeProcess::from_bytes(
        "x86.dll",
        &Fixture::x86().section(Section::text(vec![0xc3])).build(),
    )?;
    let mut e = FunctionExecutor::new(&pe)?;
    let before = (
        e.vm_context.engine.reg_read(Register::RSP),
        e.vm_context.engine.reg_read(Register::RIP),
    );
    let error = e
        .execute_win64_variadic_function(
            pe.base() + u64::from(TEXT_RVA),
            vec![],
            vec![],
            ReturnKind::InRegister,
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("requires a Win64 process"),
        "{error}"
    );
    assert_eq!(
        before,
        (
            e.vm_context.engine.reg_read(Register::RSP),
            e.vm_context.engine.reg_read(Register::RIP)
        )
    );
    Ok(())
}
