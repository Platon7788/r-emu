//! Consumer of the public rdex API, for the two repository-authored MSVC DLLs only.
use rdex::{
    ArgumentType, FunctionExecutor, PeExportTarget, PeProcess, ReturnKind, read_pe_exports,
};
use std::{error::Error, path::Path};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn open(path: &Path) -> Result<PeProcess> {
    let pe = PeProcess::open(path)?;
    if pe.image().machine() != 0x8664 {
        return Err(format!("{}: expected AMD64", path.display()).into());
    }
    Ok(pe)
}

fn export(pe: &PeProcess, name: &str) -> Result<u64> {
    let exports = read_pe_exports(pe.image())?;
    let item = exports
        .iter()
        .find(|e| e.names().any(|n| n == name))
        .ok_or_else(|| format!("missing fixture export: {name}"))?;
    let PeExportTarget::Address { rva } = item.target else {
        return Err(format!("expected a local definition for {name}").into());
    };
    pe.base()
        .checked_add(u64::from(rva))
        .ok_or_else(|| "export VA overflow".into())
}

fn returned(e: &FunctionExecutor<'_>) -> Result<()> {
    if e.vm_context.engine.cpu.rip != e.vm_context.layout.return_sentinel() {
        return Err("guest stopped before returning to the caller".into());
    }
    Ok(())
}

fn check(scalar: &Path, variadic: &Path) -> Result<(u64, u32, u32)> {
    use ArgumentType::{Float, Float32, Integer};
    let scalar = open(scalar)?;
    let mut e = FunctionExecutor::new(&scalar)?;
    e.execute_function(export(&scalar, "probe_double")?, vec![])?;
    returned(&e)?;
    let bits = e.win64_scalar_registers()?.xmm0_f64().to_bits();
    if bits != 123.625_f64.to_bits() {
        return Err(format!("probe_double returned bits {bits:#018x}").into());
    }

    let score = open(variadic)?;
    let mut e = FunctionExecutor::new(&score)?;
    e.execute_function(export(&score, "reference_score")?, vec![])?;
    returned(&e)?;
    let reference = e.get_return_value() as u32;
    e.reset_for_reuse()?;
    e.execute_win64_variadic_function(
        export(&score, "variadic_score")?,
        vec![Float32(1.25), Integer(3)],
        vec![Float32(2.5), Float(-3.5), Float32(4.25)],
        ReturnKind::InRegister,
    )?;
    returned(&e)?;
    let direct = e.win64_scalar_registers()?.rax as u32;
    if direct != 87 || direct != reference {
        return Err(format!(
            "variadic_score={direct}, compiled reference={reference}, expected 87"
        )
        .into());
    }
    Ok((bits, direct, reference))
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let (Some(scalar), Some(variadic), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: rdex-downstream-smoke probe_fns.dll variadic_score.dll".into());
    };
    let (bits, score, reference) = check(scalar.as_ref(), variadic.as_ref())?;
    println!("probe_double.bits={bits:#018x}");
    println!("variadic_score={score} reference_score={reference}");
    Ok(())
}
