//! Public-API consumer for the repository's own optimized probe_fns.c fixture.
use anyhow::{Context, Result, ensure};
use rdex::{ArgumentType, FunctionExecutor, PeExport, PeExportTarget, PeProcess, read_pe_exports};
use remu64::Register;

fn local_export(exports: &[PeExport], base: u64, name: &str) -> Result<u64> {
    let export = exports
        .iter()
        .find(|e| e.names().any(|n| n == name))
        .with_context(|| format!("fixture lacks export {name}"))?;
    let PeExportTarget::Address { rva } = export.target else {
        anyhow::bail!("fixture export {name} is not a local function");
    };
    base.checked_add(u64::from(rva))
        .context("fixture export address overflow")
}

/// Return observations only after all calls have returned to the caller and
/// their unsigned 32-bit results agree with the C source.
pub fn verify(pe: &PeProcess) -> Result<Vec<(&'static str, u32)>> {
    ensure!(pe.image().machine() == 0x8664, "expected an AMD64 fixture");
    let exports = read_pe_exports(pe.image())?;
    let leaf = local_export(&exports, pe.base(), "probe_leaf")?;
    let five = local_export(&exports, pe.base(), "probe_sd5")?;
    let mut exec = FunctionExecutor::new(pe)?;
    let mut observations = Vec::new();
    let leaf_result = |x: u32| x.wrapping_mul(37) ^ 0xa513;
    let args = [1, 2, 4, 8, 16];
    let mut changed = args;
    changed[4] += 1;
    let five_result = |[a, b, c, d, e]: [u32; 5]| a + 3 * b + 7 * c + 11 * d + 13 * e;
    for (name, address, words, expected) in [
        ("probe_leaf", leaf, &[u32::MAX][..], leaf_result(u32::MAX)),
        ("probe_sd5", five, &args[..], five_result(args)),
        ("probe_sd5", five, &changed[..], five_result(changed)),
        ("probe_leaf", leaf, &[0][..], leaf_result(0)),
    ] {
        if !observations.is_empty() {
            exec.reset_for_reuse()
                .context("resetting the previous call frame")?;
        }
        let slots = words
            .iter()
            .map(|&v| ArgumentType::Integer(u64::from(v)))
            .collect();
        exec.execute_function(address, slots)
            .with_context(|| format!("calling {name}{words:?}"))?;
        let ip = exec.vm_context.engine.reg_read(Register::RIP);
        ensure!(
            ip == exec.vm_context.layout.return_sentinel(),
            "{name}{words:?} stopped at {ip:#x}, not at the return address"
        );
        // The source returns unsigned int; upper RAX bits are not its value.
        let value = exec.get_return_value() as u32;
        ensure!(
            value == expected,
            "{name}{words:?}: got {value}, expected {expected}"
        );
        observations.push((name, value));
    }
    Ok(observations)
}
