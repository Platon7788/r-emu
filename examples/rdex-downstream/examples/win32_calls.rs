//! Run only against the repository-authored win32_scores.dll; nothing is loaded into the host.
use rdex::{
    Abi, FunctionExecutor, PeExportTarget, PeProcess, ReturnKind, Win32Argument, Win32CallOutcome,
    Win32StackMismatch, read_pe_exports,
};
use std::error::Error;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        return Err("usage: win32_calls win32_scores.dll".into());
    };
    let pe = PeProcess::open(path)?;
    if pe.image().machine() != 0x014c {
        return Err("expected the i386 fixture".into());
    }
    let exports = read_pe_exports(pe.image())?;
    let address = |name: &str| -> Result<u64> {
        let e = exports
            .iter()
            .find(|e| e.names().any(|n| n == name))
            .ok_or_else(|| format!("missing export {name}"))?;
        let PeExportTarget::Address { rva } = e.target else {
            return Err("not a local export".into());
        };
        pe.base()
            .checked_add(u64::from(rva))
            .ok_or_else(|| "export VA overflow".into())
    };
    let cdecl = address("cdecl_score")?;
    let stdcall = address("stdcall_score")?;
    let mut e = FunctionExecutor::new(&pe)?;
    let args = || [2, 3, 5].map(Win32Argument::Integer).to_vec();

    // Use the same operands for every call. The return value by itself cannot
    // distinguish these two conventions: both pass these integers on the stack.
    for (va, abi, score, pop) in [
        (cdecl, Abi::Cdecl32, 56, 0),
        (stdcall, Abi::Stdcall32, 146, 12),
    ] {
        let result = e.execute_win32_function(va, abi, args(), ReturnKind::InRegister)?;
        let Win32CallOutcome {
            eax,
            esp_after,
            entry_esp,
            ..
        } = result;
        if eax != score
            || result.marshalled.expected_callee_pop != pop
            || esp_after != entry_esp + 4 + pop
        {
            return Err(format!("unexpected result or ESP for {abi:?}").into());
        }
        println!("{abi:?}: eax={eax} callee_pop={pop}");
        e.reset_for_reuse()?;
    }
    for (va, abi, pop, delta) in [
        (cdecl, Abi::Stdcall32, 12, -12),
        (stdcall, Abi::Cdecl32, 0, 12),
    ] {
        let err = e
            .execute_win32_function(va, abi, args(), ReturnKind::InRegister)
            .err()
            .ok_or("wrong convention was accepted")?;
        let Some(m) = err.downcast_ref::<Win32StackMismatch>() else {
            return Err(err.into());
        };
        if m.abi != abi
            || m.difference() != delta
            || m.expected_callee_pop != pop
            || m.expected_esp != m.entry_esp + 4 + pop
        {
            return Err(format!("unexpected mismatch: {m}").into());
        }
        println!("wrong {abi:?}: esp_delta={:+}", m.difference());
        e.reset_for_reuse()?;
    }
    Ok(())
}
